#include "smtp/smtp_server.hpp"
#include "core/crypto.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace minimail {

using asio::awaitable;
using asio::co_spawn;
using asio::detached;
using asio::use_awaitable;
using asio::ip::tcp;

namespace {

constexpr std::size_t kMaxLineSize = 4096;
constexpr std::size_t kMaxMessageBytes = 25 * 1024 * 1024; // 25 MB

// Параметры защиты от перебора SMTP AUTH (общие для портов 587 и 465)
constexpr int kMaxAuthFails = 5;
constexpr auto kAuthFailWindow = std::chrono::minutes(10);
constexpr auto kAuthBanDuration = std::chrono::minutes(15);
constexpr std::size_t kMaxTrackedIps = 4096;

class AuthBanTracker {
public:
    std::optional<std::chrono::seconds> check_banned(const std::string& ip) {
        auto now = std::chrono::steady_clock::now();
        std::lock_guard lk(mtx_);
        auto it = entries_.find(ip);
        if (it == entries_.end()) return std::nullopt;

        if (now < it->second.banned_until) {
            auto rem = std::chrono::duration_cast<std::chrono::seconds>(
                it->second.banned_until - now);
            return rem.count() > 0 ? rem : std::chrono::seconds(1);
        }

        if (it->second.fails == 0 || (now - it->second.first_fail) > kAuthFailWindow) {
            entries_.erase(it);
        }
        return std::nullopt;
    }

    // Возвращает true, если после этой попытки IP получил бан
    bool record_failure(const std::string& ip, int& fails_out) {
        auto now = std::chrono::steady_clock::now();
        std::lock_guard lk(mtx_);

        if (entries_.size() >= kMaxTrackedIps) {
            cleanup_locked(now);
        }

        auto& e = entries_[ip];
        if (e.fails == 0 || (now - e.first_fail) > kAuthFailWindow) {
            e.fails = 0;
            e.first_fail = now;
        }

        ++e.fails;
        fails_out = e.fails;

        if (e.fails >= kMaxAuthFails) {
            e.banned_until = now + kAuthBanDuration;
            e.fails = 0;
            return true;
        }
        return false;
    }

    void record_success(const std::string& ip) {
        std::lock_guard lk(mtx_);
        entries_.erase(ip);
    }

private:
    struct Entry {
        int fails = 0;
        std::chrono::steady_clock::time_point first_fail{};
        std::chrono::steady_clock::time_point banned_until{};
    };

    void cleanup_locked(std::chrono::steady_clock::time_point now) {
        for (auto it = entries_.begin(); it != entries_.end();) {
            bool ban_expired = (now >= it->second.banned_until);
            bool window_expired = (it->second.fails == 0) || ((now - it->second.first_fail) > kAuthFailWindow);
            if (ban_expired && window_expired) {
                it = entries_.erase(it);
            } else {
                ++it;
            }
        }
    }

    std::mutex mtx_;
    std::unordered_map<std::string, Entry> entries_;
};

AuthBanTracker& auth_ban_tracker() {
    static AuthBanTracker tracker;
    return tracker;
}

bool is_stream_truncated(const asio::system_error& ex) {
    const auto& ec = ex.code();
    if (ec == asio::ssl::error::stream_truncated) return true;
    std::string msg = ec.message();
    return msg.find("stream truncated") != std::string::npos ||
           msg.find("short read") != std::string::npos;
}

bool has_header(std::string_view headers, std::string_view lower_name) {
    std::size_t i = 0;
    while (i < headers.size()) {
        std::size_t nl = headers.find('\n', i);
        std::size_t end = (nl == std::string_view::npos) ? headers.size() : nl;
        std::string_view line = headers.substr(i, end - i);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);

        if (line.size() > lower_name.size() && line[lower_name.size()] == ':') {
            bool match = true;
            for (std::size_t k = 0; k < lower_name.size(); ++k) {
                if (std::tolower(static_cast<unsigned char>(line[k])) !=
                    static_cast<unsigned char>(lower_name[k])) {
                    match = false;
                    break;
                }
            }
            if (match) return true;
        }

        if (nl == std::string_view::npos) break;
        i = nl + 1;
    }
    return false;
}

std::string rfc5322_utc_date() {
    static constexpr const char* kDays[] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
    static constexpr const char* kMonths[] = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun",
        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
    };

    std::time_t t = std::time(nullptr);
    std::tm tm_buf{};
#ifdef _WIN32
    gmtime_s(&tm_buf, &t);
#else
    gmtime_r(&t, &tm_buf);
#endif

    char buf[64]{};
    std::snprintf(buf, sizeof(buf), "%s, %02d %s %04d %02d:%02d:%02d +0000",
                  kDays[tm_buf.tm_wday % 7],
                  tm_buf.tm_mday,
                  kMonths[tm_buf.tm_mon % 12],
                  tm_buf.tm_year + 1900,
                  tm_buf.tm_hour,
                  tm_buf.tm_min,
                  tm_buf.tm_sec);
    return buf;
}

// RFC 6409 (MSA): добавляем отсутствующие Message-ID и Date при отправке от клиента
void ensure_submission_headers(std::string& raw_msg,
                               const std::string& sender_email,
                               const std::string& fallback_host) {
    auto sep = raw_msg.find("\r\n\r\n");
    std::string_view header_block = (sep == std::string::npos)
        ? std::string_view(raw_msg)
        : std::string_view(raw_msg.data(), sep);

    std::string prefix;

    if (!has_header(header_block, "message-id")) {
        std::string domain = fallback_host;
        auto at = sender_email.rfind('@');
        if (at != std::string::npos && at + 1 < sender_email.size()) {
            domain = sender_email.substr(at + 1);
        }
        auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                          std::chrono::system_clock::now().time_since_epoch()).count();
        prefix += "Message-ID: <" + std::to_string(now_ms) + "." + crypto::random_hex(8) + "@" + domain + ">\r\n";
    }

    if (!has_header(header_block, "date")) {
        prefix += "Date: " + rfc5322_utc_date() + "\r\n";
    }

    if (!prefix.empty()) {
        raw_msg.insert(0, prefix);
    }
}

} // namespace

SmtpServer::SmtpServer(asio::io_context& io,
                       Storage& storage,
                       asio::ssl::context* ssl_ctx,
                       std::string hostname,
                       uint16_t port,
                       SmtpMode mode)
    : io_(io),
      storage_(storage),
      ssl_ctx_(ssl_ctx),
      hostname_(std::move(hostname)),
      port_(port),
      mode_(mode),
      acceptor_(io, tcp::endpoint(tcp::v4(), port)) {}

const char* SmtpServer::log_tag() const {
    return mode_ == SmtpMode::Inbound ? "SMTP-IN" : "SMTP-SUB";
}

void SmtpServer::start() {
    std::string mode_str = "Inbound";
    if (mode_ == SmtpMode::Submission) mode_str = "Submission/STARTTLS";
    if (mode_ == SmtpMode::SubmissionImplicitTls) mode_str = "SMTPS/ImplicitTLS";

    storage_.log(log_tag(), "ok",
                 "Listening on 0.0.0.0:" + std::to_string(port_) +
                 " [" + mode_str + ", TLS=" + (ssl_ctx_ ? "ON" : "OFF") + "]");
    co_spawn(io_, accept_loop(), detached);
}

awaitable<void> SmtpServer::accept_loop() {
    while (true) {
        try {
            tcp::socket sock = co_await acceptor_.async_accept(use_awaitable);
            co_spawn(io_, handle_session(std::move(sock)), detached);
        } catch (const std::exception& ex) {
            if (!acceptor_.is_open()) break;
            storage_.log(log_tag(), "err", std::string("Accept error: ") + ex.what());
        }
    }
}

awaitable<void> SmtpServer::handle_session(tcp::socket plain_socket) {
    std::string peer = "unknown";
    bool suppress_disconnect_log = false;

    try {
        peer = plain_socket.remote_endpoint().address().to_string();
        const bool is_submission = (mode_ != SmtpMode::Inbound);

        // Проверяем бан IP ещё до TLS-рукопожатия и приветствия
        if (is_submission) {
            if (auto rem = auth_ban_tracker().check_banned(peer)) {
                suppress_disconnect_log = true;
                storage_.log(log_tag(), "warn",
                             "Blocked banned IP " + peer + " (" + std::to_string(rem->count()) + "s left)");
                if (mode_ == SmtpMode::Submission) {
                    const std::string reply =
                        "421 4.7.0 Too many failed authentication attempts. Try again later.\r\n";
                    co_await asio::async_write(plain_socket, asio::buffer(reply), use_awaitable);
                }
                co_return;
            }
        }

        storage_.log(log_tag(), "info", "Connection from " + peer);

        std::unique_ptr<asio::ssl::stream<tcp::socket>> tls_stream;
        bool tls_active = false;
        std::string read_buf;

        if (mode_ == SmtpMode::SubmissionImplicitTls) {
            if (!ssl_ctx_) {
                storage_.log(log_tag(), "err", "Implicit TLS port requires valid SSL context");
                co_return;
            }
            tls_stream = std::make_unique<asio::ssl::stream<tcp::socket>>(
                std::move(plain_socket), *ssl_ctx_);
            co_await tls_stream->async_handshake(asio::ssl::stream_base::server, use_awaitable);
            tls_active = true;
            storage_.log(log_tag(), "ok", "Implicit TLS established with " + peer);
        }

        auto send = [&](const std::string& reply) -> awaitable<void> {
            std::string wire = reply + "\r\n";
            if (tls_active) {
                co_await asio::async_write(*tls_stream, asio::buffer(wire), use_awaitable);
            } else {
                co_await asio::async_write(plain_socket, asio::buffer(wire), use_awaitable);
            }
        };

        auto read_line = [&]() -> awaitable<std::string> {
            std::size_t n = 0;
            if (tls_active) {
                n = co_await asio::async_read_until(
                    *tls_stream, asio::dynamic_buffer(read_buf, kMaxLineSize), "\r\n", use_awaitable);
            } else {
                n = co_await asio::async_read_until(
                    plain_socket, asio::dynamic_buffer(read_buf, kMaxLineSize), "\r\n", use_awaitable);
            }
            std::string line = read_buf.substr(0, n - 2);
            read_buf.erase(0, n);
            co_return line;
        };

        co_await send("220 " + hostname_ + " ESMTP MiniMail Ready");

        std::string auth_user;
        std::string mail_from;
        std::vector<std::string> recipients;

        while (true) {
            std::string line = co_await read_line();
            if (line.empty()) continue;

            auto sp = line.find(' ');
            std::string cmd = to_upper(sp == std::string::npos ? line : line.substr(0, sp));
            std::string arg = (sp == std::string::npos) ? "" : trim(line.substr(sp + 1));

            if (cmd == "EHLO") {
                std::string ehlo = "250-" + hostname_ + " Hello " + peer + "\r\n"
                                 + "250-SIZE " + std::to_string(kMaxMessageBytes) + "\r\n"
                                 + "250-8BITMIME\r\n";
                if (ssl_ctx_ && !tls_active) {
                    ehlo += "250-STARTTLS\r\n";
                }
                if (is_submission && tls_active) {
                    ehlo += "250-AUTH PLAIN LOGIN\r\n";
                }
                ehlo += "250 SMTPUTF8";
                co_await send(ehlo);

            } else if (cmd == "HELO") {
                co_await send("250 " + hostname_);

            } else if (cmd == "STARTTLS") {
                if (tls_active) {
                    co_await send("454 4.7.0 TLS already active");
                    continue;
                }
                if (!ssl_ctx_) {
                    co_await send("454 4.7.0 TLS not available");
                    continue;
                }
                if (!read_buf.empty()) {
                    co_await send("501 5.5.4 Cannot pipeline commands across STARTTLS");
                    break;
                }

                co_await send("220 2.0.0 Ready to start TLS");

                tls_stream = std::make_unique<asio::ssl::stream<tcp::socket>>(
                    std::move(plain_socket), *ssl_ctx_);
                co_await tls_stream->async_handshake(asio::ssl::stream_base::server, use_awaitable);
                tls_active = true;
                read_buf.clear();
                mail_from.clear();
                recipients.clear();
                auth_user.clear();
                storage_.log(log_tag(), "ok", "STARTTLS upgraded with " + peer);

            } else if (cmd == "AUTH") {
                if (!is_submission) {
                    co_await send("503 5.5.1 AUTH is only available on submission ports");
                    continue;
                }
                if (!tls_active) {
                    co_await send("530 5.7.0 Must issue a STARTTLS command first");
                    continue;
                }
                if (!auth_user.empty()) {
                    co_await send("503 5.5.1 Already authenticated");
                    continue;
                }

                if (auto rem = auth_ban_tracker().check_banned(peer)) {
                    suppress_disconnect_log = true;
                    storage_.log(log_tag(), "warn",
                                 "Rejected AUTH from banned IP " + peer + " (" + std::to_string(rem->count()) + "s left)");
                    co_await send("421 4.7.0 Too many failed authentication attempts. Try again later.");
                    break;
                }

                auto sp2 = arg.find(' ');
                std::string mech = to_upper(sp2 == std::string::npos ? arg : arg.substr(0, sp2));
                std::string init_resp = (sp2 == std::string::npos) ? "" : trim(arg.substr(sp2 + 1));

                std::string user;
                std::string pass;
                bool canceled = false;

                if (mech == "PLAIN") {
                    if (init_resp.empty()) {
                        co_await send("334 ");
                        init_resp = trim(co_await read_line());
                    }
                    if (init_resp == "*") {
                        canceled = true;
                    } else if (auto dec = crypto::base64_decode(init_resp)) {
                        auto p1 = dec->find('\0');
                        auto p2 = (p1 == std::string::npos) ? std::string::npos : dec->find('\0', p1 + 1);
                        if (p1 != std::string::npos && p2 != std::string::npos) {
                            user = dec->substr(p1 + 1, p2 - p1 - 1);
                            pass = dec->substr(p2 + 1);
                        }
                    }
                } else if (mech == "LOGIN") {
                    std::string b64_user = init_resp;
                    if (b64_user.empty()) {
                        co_await send("334 VXNlcm5hbWU6"); // "Username:"
                        b64_user = trim(co_await read_line());
                    }
                    if (b64_user == "*") {
                        canceled = true;
                    } else {
                        co_await send("334 UGFzc3dvcmQ6"); // "Password:"
                        std::string b64_pass = trim(co_await read_line());
                        if (b64_pass == "*") {
                            canceled = true;
                        } else {
                            auto du = crypto::base64_decode(b64_user);
                            auto dp = crypto::base64_decode(b64_pass);
                            if (du && dp) {
                                user = *du;
                                pass = *dp;
                            }
                        }
                    }
                } else {
                    co_await send("504 5.5.4 Unrecognized authentication type");
                    continue;
                }

                if (canceled) {
                    co_await send("501 5.7.0 Authentication canceled");
                    continue;
                }

                if (!user.empty() && storage_.verify_mailbox_credentials(user, pass)) {
                    auth_ban_tracker().record_success(peer);
                    suppress_disconnect_log = false;
                    auth_user = user;
                    std::transform(auth_user.begin(), auth_user.end(), auth_user.begin(),
                                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                    storage_.log(log_tag(), "ok", "AUTH " + mech + " success for <" + auth_user + "> from " + peer);
                    co_await send("235 2.7.0 Authentication successful");
                } else {
                    int fails = 0;
                    bool banned = auth_ban_tracker().record_failure(peer, fails);
                    suppress_disconnect_log = true;

                    if (banned) {
                        storage_.log(log_tag(), "err",
                                     "AUTH " + mech + " failed (" + std::to_string(fails) + "/" +
                                     std::to_string(kMaxAuthFails) + ") for <" + user + "> from " + peer +
                                     " - IP banned for " + std::to_string(kAuthBanDuration.count()) + "m");
                        co_await send("421 4.7.0 Too many failed authentication attempts. Try again later.");
                        break;
                    }

                    storage_.log(log_tag(), "warn",
                                 "AUTH " + mech + " failed (" + std::to_string(fails) + "/" +
                                 std::to_string(kMaxAuthFails) + ") for <" + user + "> from " + peer);
                    co_await send("535 5.7.8 Authentication credentials invalid");
                }

            } else if (cmd == "MAIL") {
                if (is_submission) {
                    if (!tls_active) {
                        co_await send("530 5.7.0 Must issue a STARTTLS command first");
                        continue;
                    }
                    if (auth_user.empty()) {
                        co_await send("530 5.7.0 Authentication required");
                        continue;
                    }
                }

                suppress_disconnect_log = false;
                mail_from = extract_email(arg);
                if (is_submission && !mail_from.empty() && mail_from != auth_user) {
                    co_await send("553 5.7.1 Sender address rejected: not owned by authenticated user");
                    mail_from.clear();
                    continue;
                }

                recipients.clear();
                co_await send("250 2.1.0 OK");

            } else if (cmd == "RCPT") {
                if (is_submission && auth_user.empty()) {
                    co_await send("530 5.7.0 Authentication required");
                    continue;
                }

                std::string rcpt = extract_email(arg);
                if (rcpt.empty() || rcpt.find('@') == std::string::npos) {
                    co_await send("501 5.1.3 Bad recipient address syntax");
                    continue;
                }

                auto local_mb = storage_.find_mailbox(rcpt);
                if (local_mb) {
                    recipients.push_back(local_mb->address);
                    co_await send("250 2.1.5 OK");
                } else if (!auth_user.empty()) {
                    recipients.push_back(rcpt);
                    co_await send("250 2.1.5 OK (outbound)");
                } else {
                    storage_.log(log_tag(), "warn", "Rejected unknown/relay recipient <" + rcpt + "> from " + peer);
                    co_await send("550 5.7.1 Relay access denied / User unknown");
                }

            } else if (cmd == "DATA") {
                if (recipients.empty()) {
                    co_await send("503 5.5.1 Need RCPT command first");
                    continue;
                }
                co_await send("354 Start mail input; end with <CRLF>.<CRLF>");

                std::string message_data;
                bool size_exceeded = false;

                while (true) {
                    std::string dline = co_await read_line();
                    if (dline == ".") break;
                    if (!dline.empty() && dline[0] == '.') dline.erase(0, 1);

                    if (message_data.size() + dline.size() + 2 > kMaxMessageBytes) {
                        size_exceeded = true;
                    } else if (!size_exceeded) {
                        message_data += dline + "\r\n";
                    }
                }

                if (size_exceeded) {
                    co_await send("552 5.3.4 Message size exceeds fixed limit");
                } else {
                    if (is_submission && !auth_user.empty()) {
                        ensure_submission_headers(message_data, mail_from.empty() ? auth_user : mail_from, hostname_);
                    }

                    for (const auto& rcpt : recipients) {
                        if (auto mb = storage_.find_mailbox(rcpt)) {
                            if (mb->keep_local_copy) {
                                auto saved = storage_.save_eml(*mb, mail_from, message_data);
                                storage_.log(log_tag(), "ok",
                                             "Stored " + std::to_string(message_data.size()) +
                                             "B from <" + mail_from + "> to <" + mb->address + "> -> " + saved.filename().string());
                            }
                            if (!mb->forward_to.empty()) {
                                std::string fwd_data = "Delivered-To: " + mb->address + "\r\n" + message_data;
                                auto qid = storage_.enqueue_outbound(
                                    mail_from, mb->forward_to, fwd_data, mb->srs_enabled, mb->domain);
                                storage_.log("SMTP-OUT", "info",
                                    "Queued forward #" + std::to_string(qid) + " <" + mb->address +
                                    "> -> <" + mb->forward_to + "> (SRS=" + (mb->srs_enabled ? "ON" : "OFF") + ")");
                            }
                        } else if (!auth_user.empty()) {
                            auto qid = storage_.enqueue_outbound(
                                mail_from.empty() ? auth_user : mail_from, rcpt, message_data, false);
                            storage_.log("SMTP-OUT", "ok",
                                         "Queued outbound #" + std::to_string(qid) + " from <" + auth_user +
                                         "> to <" + rcpt + "> (" + std::to_string(message_data.size()) + "B)");
                        }
                    }
                    suppress_disconnect_log = true;
                    co_await send("250 2.0.0 OK queued");
                }
                mail_from.clear();
                recipients.clear();

            } else if (cmd == "RSET") {
                mail_from.clear();
                recipients.clear();
                co_await send("250 OK");

            } else if (cmd == "NOOP") {
                co_await send("250 OK");

            } else if (cmd == "QUIT") {
                suppress_disconnect_log = true;
                co_await send("221 2.0.0 Bye");
                break;

            } else {
                co_await send("500 5.5.1 Command unrecognized");
            }
        }
    } catch (const asio::system_error& ex) {
        if (is_stream_truncated(ex)) {
            co_return;
        }
        const auto& ec = ex.code();
        if (suppress_disconnect_log &&
            (ec == asio::error::eof ||
             ec == asio::error::connection_reset ||
             ec == asio::error::connection_aborted)) {
            co_return;
        }
        storage_.log(log_tag(), "info", "Session closed (" + peer + "): " + ex.what());
    } catch (const std::exception& ex) {
        storage_.log(log_tag(), "info", "Session closed (" + peer + "): " + ex.what());
    }
}

std::string SmtpServer::extract_email(std::string_view arg) {
    auto l = arg.find('<');
    auto r = arg.find('>');
    std::string_view raw;
    if (l != std::string_view::npos && r != std::string_view::npos && r > l) {
        raw = arg.substr(l + 1, r - l - 1);
    } else {
        auto colon = arg.find(':');
        raw = (colon != std::string_view::npos) ? arg.substr(colon + 1) : arg;
        auto sp = raw.find(' ');
        if (sp != std::string_view::npos) raw = raw.substr(0, sp);
    }

    std::string out(raw);
    out.erase(std::remove_if(out.begin(), out.end(), [](unsigned char c) { return std::isspace(c); }), out.end());
    std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

std::string SmtpServer::to_upper(std::string_view s) {
    std::string out(s);
    std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    return out;
}

std::string SmtpServer::trim(std::string_view s) {
    std::size_t a = 0;
    while (a < s.size() && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    std::size_t b = s.size();
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return std::string(s.substr(a, b - a));
}

} // namespace minimail