#include "web/web_admin.hpp"
#include "core/crypto.hpp"
#include "core/dkim_srs.hpp"

#include <nlohmann/json.hpp>

namespace minimail {

using json = nlohmann::json;

namespace {
constexpr auto kSessionTtl = std::chrono::hours(12);
constexpr int kMaxLoginFails = 5;
constexpr auto kLockoutDuration = std::chrono::seconds(60);
constexpr const char* kCookieName = "minimail_session";
} // namespace

WebAdmin::WebAdmin(Storage& storage,
                   std::string bind_ip,
                   uint16_t port,
                   std::filesystem::path webui_dir)
    : storage_(storage),
      bind_ip_(std::move(bind_ip)),
      port_(port),
      webui_dir_(std::move(webui_dir)) {
    setup_routes();
}

WebAdmin::~WebAdmin() {
    stop();
}

std::optional<std::string> WebAdmin::extract_cookie(const std::string& header, const std::string& name) {
    std::size_t pos = 0;
    while (pos < header.size()) {
        while (pos < header.size() && (header[pos] == ' ' || header[pos] == ';')) ++pos;
        auto end = header.find(';', pos);
        if (end == std::string::npos) end = header.size();
        auto eq = header.find('=', pos);
        if (eq != std::string::npos && eq < end) {
            std::string k = header.substr(pos, eq - pos);
            if (k == name) {
                return header.substr(eq + 1, end - eq - 1);
            }
        }
        pos = end + 1;
    }
    return std::nullopt;
}

std::optional<std::string> WebAdmin::authenticate_request(const httplib::Request& req) {
    auto cookie_hdr = req.get_header_value("Cookie");
    if (cookie_hdr.empty()) return std::nullopt;

    auto token = extract_cookie(cookie_hdr, kCookieName);
    if (!token || token->empty()) return std::nullopt;

    auto now = std::chrono::steady_clock::now();
    std::lock_guard lk(auth_mtx_);
    auto it = sessions_.find(*token);
    if (it == sessions_.end()) return std::nullopt;

    if (now - it->second.last_seen > kSessionTtl) {
        sessions_.erase(it);
        return std::nullopt;
    }

    it->second.last_seen = now;
    return it->second.username;
}

std::string WebAdmin::create_session(const std::string& username) {
    auto token = crypto::random_hex(32);
    auto now = std::chrono::steady_clock::now();

    std::lock_guard lk(auth_mtx_);
    for (auto it = sessions_.begin(); it != sessions_.end();) {
        if (now - it->second.last_seen > kSessionTtl) {
            it = sessions_.erase(it);
        } else {
            ++it;
        }
    }
    sessions_[token] = Session{username, now};
    return token;
}

void WebAdmin::destroy_session(const std::string& token) {
    std::lock_guard lk(auth_mtx_);
    sessions_.erase(token);
}

void WebAdmin::clear_other_sessions(const std::string& keep_token) {
    std::lock_guard lk(auth_mtx_);
    for (auto it = sessions_.begin(); it != sessions_.end();) {
        if (it->first != keep_token) {
            it = sessions_.erase(it);
        } else {
            ++it;
        }
    }
}

void WebAdmin::set_session_cookie(httplib::Response& res, const std::string& token) {
    res.set_header(
        "Set-Cookie",
        std::string(kCookieName) + "=" + token + "; Path=/; HttpOnly; SameSite=Strict; Max-Age=43200");
}

void WebAdmin::clear_session_cookie(httplib::Response& res) {
    res.set_header(
        "Set-Cookie",
        std::string(kCookieName) + "=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0");
}

void WebAdmin::setup_routes() {
    // Защита всех /api/* эндпоинтов (кроме /api/auth/status|setup|login|logout)
    server_.set_pre_routing_handler([this](const httplib::Request& req, httplib::Response& res) {
        if (!req.path.starts_with("/api/")) {
            return httplib::Server::HandlerResponse::Unhandled;
        }
        if (req.path == "/api/auth/status" ||
            req.path == "/api/auth/setup" ||
            req.path == "/api/auth/login" ||
            req.path == "/api/auth/logout") {
            return httplib::Server::HandlerResponse::Unhandled;
        }

        if (!authenticate_request(req)) {
            res.status = 401;
            res.set_content(R"({"error":"Unauthorized"})", "application/json");
            return httplib::Server::HandlerResponse::Handled;
        }
        return httplib::Server::HandlerResponse::Unhandled;
    });

    // Статика веб-морды (webui/index.html)
    if (std::filesystem::exists(webui_dir_)) {
        server_.set_mount_point("/", webui_dir_.string());
    }

    // --- Авторизация ---
    server_.Get("/api/auth/status", [this](const httplib::Request& req, httplib::Response& res) {
        bool setup_required = !storage_.get_setting("admin_password_hash").has_value();
        auto user = setup_required ? std::nullopt : authenticate_request(req);
        json j = {
            {"setup_required", setup_required},
            {"authenticated", user.has_value()},
            {"username", user.value_or("")}
        };
        res.set_content(j.dump(), "application/json");
    });

    server_.Post("/api/auth/setup", [this](const httplib::Request& req, httplib::Response& res) {
        if (storage_.get_setting("admin_password_hash").has_value()) {
            res.status = 403;
            res.set_content(R"({"error":"Admin account already configured"})", "application/json");
            return;
        }
        try {
            auto body = json::parse(req.body);
            std::string user = body.value("username", "admin");
            std::string pass = body.at("password").get<std::string>();

            if (user.empty() || pass.size() < 8) {
                res.status = 400;
                res.set_content(R"({"error":"Логин не может быть пустым, пароль — минимум 8 символов"})", "application/json");
                return;
            }

            storage_.set_setting("admin_user", user);
            storage_.set_setting("admin_password_hash", crypto::hash_password(pass));

            auto token = create_session(user);
            set_session_cookie(res, token);
            storage_.log("WEB", "ok", "Initial admin account created (" + user + ") from " + req.remote_addr);
            res.status = 201;
            res.set_content(json({{"ok", true}, {"username", user}}).dump(), "application/json");
        } catch (...) {
            res.status = 400;
            res.set_content(R"({"error":"Invalid JSON"})", "application/json");
        }
    });

    server_.Post("/api/auth/login", [this](const httplib::Request& req, httplib::Response& res) {
        auto stored_hash = storage_.get_setting("admin_password_hash");
        auto stored_user = storage_.get_setting("admin_user").value_or("admin");
        if (!stored_hash) {
            res.status = 409;
            res.set_content(R"({"error":"Setup required"})", "application/json");
            return;
        }

        auto now = std::chrono::steady_clock::now();
        {
            std::lock_guard lk(auth_mtx_);
            auto it = login_limits_.find(req.remote_addr);
            if (it != login_limits_.end() && now < it->second.locked_until) {
                auto secs = std::chrono::duration_cast<std::chrono::seconds>(it->second.locked_until - now).count();
                res.status = 429;
                res.set_content(
                    json({{"error", "Слишком много попыток. Повторите через " + std::to_string(secs + 1) + " сек."}}).dump(),
                    "application/json");
                return;
            }
        }

        try {
            auto body = json::parse(req.body);
            std::string user = body.at("username").get<std::string>();
            std::string pass = body.at("password").get<std::string>();

            if (user == stored_user && crypto::verify_password(pass, *stored_hash)) {
                {
                    std::lock_guard lk(auth_mtx_);
                    login_limits_.erase(req.remote_addr);
                }
                auto token = create_session(user);
                set_session_cookie(res, token);
                storage_.log("WEB", "ok", "Admin login (" + user + ") from " + req.remote_addr);
                res.set_content(json({{"ok", true}, {"username", user}}).dump(), "application/json");
                return;
            }

            {
                std::lock_guard lk(auth_mtx_);
                auto& lim = login_limits_[req.remote_addr];
                if (++lim.fails >= kMaxLoginFails) {
                    lim.locked_until = now + kLockoutDuration;
                    lim.fails = 0;
                    storage_.log("WEB", "err", "Login lockout (60s) for IP " + req.remote_addr);
                } else {
                    storage_.log("WEB", "warn", "Failed login attempt from " + req.remote_addr);
                }
            }
            res.status = 401;
            res.set_content(R"({"error":"Неверный логин или пароль"})", "application/json");
        } catch (...) {
            res.status = 400;
            res.set_content(R"({"error":"Invalid JSON"})", "application/json");
        }
    });

    server_.Post("/api/auth/logout", [this](const httplib::Request& req, httplib::Response& res) {
        if (auto token = extract_cookie(req.get_header_value("Cookie"), kCookieName)) {
            destroy_session(*token);
        }
        clear_session_cookie(res);
        res.set_content(R"({"ok":true})", "application/json");
    });

    server_.Post("/api/auth/change-password", [this](const httplib::Request& req, httplib::Response& res) {
        auto stored_hash = storage_.get_setting("admin_password_hash");
        if (!stored_hash) {
            res.status = 400;
            res.set_content(R"({"error":"Admin not configured"})", "application/json");
            return;
        }
        try {
            auto body = json::parse(req.body);
            std::string current_pass = body.at("current_password").get<std::string>();
            std::string new_pass = body.at("new_password").get<std::string>();

            if (!crypto::verify_password(current_pass, *stored_hash)) {
                res.status = 403;
                res.set_content(R"({"error":"Текущий пароль указан неверно"})", "application/json");
                return;
            }
            if (new_pass.size() < 8) {
                res.status = 400;
                res.set_content(R"({"error":"Новый пароль должен быть не короче 8 символов"})", "application/json");
                return;
            }

            storage_.set_setting("admin_password_hash", crypto::hash_password(new_pass));
            if (auto token = extract_cookie(req.get_header_value("Cookie"), kCookieName)) {
                clear_other_sessions(*token);
            }
            storage_.log("WEB", "ok", "Admin password updated from " + req.remote_addr);
            res.set_content(R"({"ok":true})", "application/json");
        } catch (...) {
            res.status = 400;
            res.set_content(R"({"error":"Invalid JSON"})", "application/json");
        }
    });

    // --- Статус ---
    server_.Get("/api/status", [this](const httplib::Request&, httplib::Response& res) {
        json j = {
            {"bind_ip", bind_ip_},
            {"lan_warning", bind_ip_ == "0.0.0.0"},
            {"domains_count", storage_.list_domains().size()},
            {"mailboxes_count", storage_.list_mailboxes().size()},
            {"received_count", storage_.received_count()}
        };
        res.set_content(j.dump(), "application/json");
    });

    // --- Домены и DKIM ---
    server_.Get("/api/domains", [this](const httplib::Request&, httplib::Response& res) {
        json arr = json::array();
        for (const auto& d : storage_.list_domains()) {
            arr.push_back({{"id", d.id}, {"name", d.name}, {"enabled", d.enabled}});
        }
        res.set_content(arr.dump(), "application/json");
    });

    server_.Post("/api/domains", [this](const httplib::Request& req, httplib::Response& res) {
        try {
            auto body = json::parse(req.body);
            std::string name = body.at("name").get<std::string>();
            if (storage_.add_domain(name)) {
                storage_.log("WEB", "ok", "Added domain: " + name);
                res.status = 201;
                res.set_content(R"({"ok":true})", "application/json");
            } else {
                res.status = 409;
                res.set_content(R"({"error":"Domain already exists"})", "application/json");
            }
        } catch (...) {
            res.status = 400;
            res.set_content(R"({"error":"Invalid JSON"})", "application/json");
        }
    });

    server_.Patch(R"(/api/domains/(\d+))", [this](const httplib::Request& req, httplib::Response& res) {
        try {
            int64_t id = std::stoll(req.matches[1]);
            auto body = json::parse(req.body);
            bool enabled = body.at("enabled").get<bool>();
            storage_.set_domain_enabled(id, enabled);
            storage_.log("WEB", "info", "Domain #" + std::to_string(id) + (enabled ? " enabled" : " disabled"));
            res.set_content(R"({"ok":true})", "application/json");
        } catch (...) {
            res.status = 400;
            res.set_content(R"({"error":"Invalid JSON"})", "application/json");
        }
    });

    server_.Delete(R"(/api/domains/(\d+))", [this](const httplib::Request& req, httplib::Response& res) {
        int64_t id = std::stoll(req.matches[1]);
        storage_.delete_domain(id);
        storage_.log("WEB", "warn", "Deleted domain #" + std::to_string(id));
        res.set_content(R"({"ok":true})", "application/json");
    });

    server_.Get(R"(/api/domains/([a-zA-Z0-9.-]+)/dkim)", [this](const httplib::Request& req, httplib::Response& res) {
        std::string dom = req.matches[1];
        auto txt = dkim_srs::get_dkim_dns_txt(storage_.data_dir() / "dkim", dom);
        if (!txt) {
            res.status = 500;
            res.set_content(R"({"error":"Cannot generate DKIM key"})", "application/json");
            return;
        }
        json j = {
            {"domain", dom},
            {"selector", "s1"},
            {"record_name", "s1._domainkey." + dom},
            {"txt_value", *txt}
        };
        res.set_content(j.dump(), "application/json");
    });

    // --- Почтовые ящики ---
    server_.Get("/api/mailboxes", [this](const httplib::Request&, httplib::Response& res) {
        json arr = json::array();
        for (const auto& m : storage_.list_mailboxes()) {
            arr.push_back({
                {"id", m.id},
                {"address", m.address},
                {"domain", m.domain},
                {"forward_to", m.forward_to},
                {"srs_enabled", m.srs_enabled},
                {"keep_local_copy", m.keep_local_copy},
                {"enabled", m.enabled}
            });
        }
        res.set_content(arr.dump(), "application/json");
    });

    server_.Post("/api/mailboxes", [this](const httplib::Request& req, httplib::Response& res) {
        try {
            auto body = json::parse(req.body);
            std::string addr = body.at("address").get<std::string>();
            std::string pass = body.value("password", "");
            std::string pass_hash = pass.empty() ? "" : crypto::hash_password(pass);
            std::string fwd  = body.value("forward_to", "");
            bool srs         = body.value("srs_enabled", true);
            bool keep        = body.value("keep_local_copy", true);

            if (storage_.add_mailbox(addr, pass_hash, fwd, srs, keep)) {
                storage_.log("WEB", "ok", "Created mailbox: " + addr);
                res.status = 201;
                res.set_content(R"({"ok":true})", "application/json");
            } else {
                res.status = 409;
                res.set_content(R"({"error":"Cannot create mailbox"})", "application/json");
            }
        } catch (...) {
            res.status = 400;
            res.set_content(R"({"error":"Invalid JSON"})", "application/json");
        }
    });

    server_.Put(R"(/api/mailboxes/(\d+))", [this](const httplib::Request& req, httplib::Response& res) {
        try {
            int64_t id = std::stoll(req.matches[1]);
            auto body = json::parse(req.body);
            std::string pass = body.value("password", "");
            std::string pass_hash = pass.empty() ? "" : crypto::hash_password(pass);
            std::string fwd  = body.value("forward_to", "");
            bool srs         = body.value("srs_enabled", true);
            bool keep        = body.value("keep_local_copy", true);
            bool enabled     = body.value("enabled", true);

            if (storage_.update_mailbox(id, pass_hash, fwd, srs, keep, enabled)) {
                storage_.log("WEB", "ok", "Updated mailbox #" + std::to_string(id));
                res.set_content(R"({"ok":true})", "application/json");
            } else {
                res.status = 404;
                res.set_content(R"({"error":"Mailbox not found"})", "application/json");
            }
        } catch (...) {
            res.status = 400;
            res.set_content(R"({"error":"Invalid JSON"})", "application/json");
        }
    });

    server_.Delete(R"(/api/mailboxes/(\d+))", [this](const httplib::Request& req, httplib::Response& res) {
        int64_t id = std::stoll(req.matches[1]);
        storage_.delete_mailbox(id);
        storage_.log("WEB", "warn", "Deleted mailbox #" + std::to_string(id));
        res.set_content(R"({"ok":true})", "application/json");
    });

    // --- Исходящая очередь ---
    server_.Get("/api/queue", [this](const httplib::Request&, httplib::Response& res) {
        json arr = json::array();
        for (const auto& q : storage_.list_queue_items(100)) {
            arr.push_back({
                {"id", q.id},
                {"mail_from", q.mail_from},
                {"rcpt_to", q.rcpt_to},
                {"srs_rewrite", q.srs_rewrite},
                {"srs_domain", q.srs_domain},
                {"attempts", q.attempts},
                {"next_attempt", q.next_attempt},
                {"last_error", q.last_error},
                {"status", q.status},
                {"created_at", q.created_at}
            });
        }
        res.set_content(arr.dump(), "application/json");
    });

    server_.Post(R"(/api/queue/(\d+)/retry)", [this](const httplib::Request& req, httplib::Response& res) {
        int64_t id = std::stoll(req.matches[1]);
        storage_.retry_queue_now(id);
        storage_.log("WEB", "info", "Triggered immediate retry for queue #" + std::to_string(id));
        res.set_content(R"({"ok":true})", "application/json");
    });

    server_.Delete(R"(/api/queue/(\d+))", [this](const httplib::Request& req, httplib::Response& res) {
        int64_t id = std::stoll(req.matches[1]);
        storage_.delete_queue_item(id);
        storage_.log("WEB", "warn", "Deleted queue item #" + std::to_string(id));
        res.set_content(R"({"ok":true})", "application/json");
    });

    // --- Живые логи (SSE) ---
    server_.Get("/api/logs/stream", [this](const httplib::Request&, httplib::Response& res) {
        res.set_header("Cache-Control", "no-cache");
        res.set_header("Connection", "keep-alive");

        auto last_seq = std::make_shared<uint64_t>(0);
        res.set_chunked_content_provider(
            "text/event-stream",
            [this, last_seq](std::size_t, httplib::DataSink& sink) {
                if (stopping_.load()) return false;

                auto entries = storage_.get_logs_since(*last_seq, 5000, stopping_);
                if (stopping_.load()) return false;

                if (entries.empty()) {
                    const char* ping = ": ping\n\n";
                    return sink.write(ping, 8);
                }

                for (const auto& e : entries) {
                    *last_seq = e.seq;
                    json j = {
                        {"seq", e.seq},
                        {"time", e.timestamp},
                        {"tag", e.tag},
                        {"level", e.level},
                        {"message", e.message}
                    };
                    std::string chunk = "data: " + j.dump() + "\n\n";
                    if (!sink.write(chunk.data(), chunk.size())) return false;
                }
                return true;
            }
        );
    });
}

void WebAdmin::start() {
    if (bind_ip_ == "0.0.0.0") {
        storage_.log("WEB", "warn", "Web admin bound to 0.0.0.0! Restrict to LAN IP in production.");
    }
    storage_.log("WEB", "ok", "Web admin available at http://" + bind_ip_ + ":" + std::to_string(port_));
    thread_ = std::thread([this] {
        server_.listen(bind_ip_, port_);
    });
}

void WebAdmin::stop() {
    if (stopping_.exchange(true)) return;
    storage_.notify_shutdown();
    server_.stop();
    if (thread_.joinable()) thread_.join();
}

} // namespace minimail