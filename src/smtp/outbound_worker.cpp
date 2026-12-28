#include "smtp/outbound_worker.hpp"
#include "core/crypto.hpp"
#include "core/dkim_srs.hpp"
#include "core/dns_mx.hpp"

#include <asio.hpp>
#include <asio/ssl.hpp>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <fstream>
#include <memory>
#include <sstream>
#include <vector>

namespace minimail {

    using asio::ip::tcp;

    namespace {

        constexpr auto kIoTimeout = std::chrono::seconds(20);

        std::string domain_of(const std::string& email) {
            auto at = email.rfind('@');
            if (at == std::string::npos || at + 1 >= email.size()) return "";
            std::string d = email.substr(at + 1);
            std::transform(d.begin(), d.end(), d.begin(),
                [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            return d;
        }

        struct TimeoutState {
            asio::error_code ec = asio::error::timed_out;
            bool done = false;
        };

        struct SmtpReply {
            int code = 0;
            std::string text;
        };

        // Превращает сырой .eml в поток RFC 5321 DATA с dot-stuffing и терминатором \r\n.\r\n
        std::string prepare_smtp_data(const std::string& raw) {
            std::string out;
            out.reserve(raw.size() + 64);

            std::size_t i = 0;
            while (i < raw.size()) {
                std::size_t nl = raw.find('\n', i);
                std::size_t end = (nl == std::string::npos) ? raw.size() : nl;
                std::string_view line(raw.data() + i, end - i);
                if (!line.empty() && line.back() == '\r') line.remove_suffix(1);

                if (!line.empty() && line[0] == '.') out.push_back('.');
                out.append(line.data(), line.size());
                out += "\r\n";

                if (nl == std::string::npos) break;
                i = nl + 1;
            }

            out += ".\r\n";
            return out;
        }

        int64_t backoff_seconds(int attempt) {
            static constexpr int64_t kDelays[] = { 60, 300, 900, 1800, 3600, 7200, 14400 };
            int idx = std::clamp(attempt - 1, 0, static_cast<int>(std::size(kDelays) - 1));
            return kDelays[idx];
        }

    } // namespace

    OutboundWorker::OutboundWorker(Storage& storage,
        std::string hostname,
        std::string dkim_selector,
        RelayConfig relay)
        : storage_(storage),
        hostname_(std::move(hostname)),
        dkim_selector_(std::move(dkim_selector)),
        relay_(std::move(relay)) {}

    OutboundWorker::~OutboundWorker() {
        stop();
    }

    void OutboundWorker::start() {
        srs_secret_ = storage_.get_or_create_srs_secret();
        if (!relay_.host.empty()) {
            storage_.log("SMTP-OUT", "ok",
                "Outbound worker started (Smart Host: " + relay_.host + ":" + std::to_string(relay_.port) + ")");
        }
        else {
            storage_.log("SMTP-OUT", "ok", "Outbound worker started (Direct MX + STARTTLS + DKIM/SRS)");
        }
        thread_ = std::thread([this] { run_loop(); });
    }

    void OutboundWorker::stop() {
        if (stopping_.exchange(true)) return;
        if (thread_.joinable()) thread_.join();
    }

    void OutboundWorker::run_loop() {
        while (!stopping_.load()) {
            auto items = storage_.fetch_due_queue_items(10);
            for (const auto& item : items) {
                if (stopping_.load()) break;
                process_item(item);
            }

            for (int i = 0; i < 50 && !stopping_.load(); ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        }
    }

    void OutboundWorker::process_item(const QueueItem& item) {
        // 1. Читаем .eml из data/queue/
        std::ifstream ifs(item.eml_path, std::ios::binary);
        if (!ifs) {
            storage_.log("SMTP-OUT", "err", "Queue #" + std::to_string(item.id) + ": missing EML file");
            storage_.mark_queue_retry(item.id, item.attempts + 1, 0, "Missing EML file on disk", true);
            return;
        }
        std::ostringstream ss;
        ss << ifs.rdbuf();
        std::string raw_msg = ss.str();

        // 2. Готовим конвертный MAIL FROM (SRS0 для пересылки) и DKIM-подпись (для своих доменов)
        std::string envelope_from = item.mail_from;
        std::string payload = raw_msg;
        auto dkim_dir = storage_.data_dir() / "dkim";

        if (item.srs_rewrite && !item.srs_domain.empty()) {
            envelope_from = dkim_srs::srs0_rewrite(item.mail_from, item.srs_domain, srs_secret_);
            storage_.log("SMTP-OUT", "info",
                "Queue #" + std::to_string(item.id) + " SRS0: <" + item.mail_from + "> -> <" + envelope_from + ">");
        }
        else {
            std::string sender_dom = domain_of(item.mail_from);
            if (!sender_dom.empty()) {
                if (auto signed_msg = dkim_srs::sign_dkim(raw_msg, sender_dom, dkim_selector_, dkim_dir)) {
                    payload = std::move(*signed_msg);
                    storage_.log("SMTP-OUT", "info",
                        "Queue #" + std::to_string(item.id) + " signed DKIM (" + dkim_selector_ + "._domainkey." + sender_dom + ")");
                }
            }
        }

        // 3. Определяем цели доставки (Smart Host или MX-записи получателя)
        DeliveryResult last_res{ false, false, "No MX hosts available" };

        if (!relay_.host.empty()) {
            last_res = deliver_to_host(relay_.host, relay_.port, envelope_from, item.rcpt_to, payload, !relay_.username.empty());
        }
        else {
            std::string rcpt_dom = domain_of(item.rcpt_to);
            auto mx_list = dns::resolve_mx(rcpt_dom);
            if (mx_list.empty()) {
                last_res = { false, false, "DNS MX lookup failed for " + rcpt_dom };
            }
            else {
                for (const auto& mx : mx_list) {
                    if (stopping_.load()) return;
                    storage_.log("SMTP-OUT", "info",
                        "Queue #" + std::to_string(item.id) + " trying MX " + mx.host +
                        " (prio " + std::to_string(mx.priority) + ") for <" + item.rcpt_to + ">");
                    last_res = deliver_to_host(mx.host, 25, envelope_from, item.rcpt_to, payload, false);
                    if (last_res.success || last_res.permanent) break;
                }
            }
        }

        // 4. Обновляем статус в SQLite
        if (last_res.success) {
            storage_.mark_queue_sent(item.id, item.eml_path);
            storage_.log("SMTP-OUT", "ok",
                "Queue #" + std::to_string(item.id) + " delivered to <" + item.rcpt_to + ">");
        }
        else {
            int next_attempt_num = item.attempts + 1;
            auto now_sec = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            int64_t delay = backoff_seconds(next_attempt_num);
            storage_.mark_queue_retry(item.id, next_attempt_num, now_sec + delay, last_res.error, last_res.permanent);

            if (last_res.permanent || next_attempt_num >= 8) {
                storage_.log("SMTP-OUT", "err",
                    "Queue #" + std::to_string(item.id) + " FAILED permanently: " + last_res.error);
            }
            else {
                storage_.log("SMTP-OUT", "warn",
                    "Queue #" + std::to_string(item.id) + " deferred (attempt " +
                    std::to_string(next_attempt_num) + "/8, retry in " +
                    std::to_string(delay) + "s): " + last_res.error);
            }
        }
    }

    OutboundWorker::DeliveryResult OutboundWorker::deliver_to_host(const std::string& host,
        uint16_t port,
        const std::string& envelope_from,
        const std::string& rcpt_to,
        const std::string& message_data,
        bool use_relay_auth) {
        try {
            // Порядок объявления важен: при выходе сокеты закроются раньше read_buf, ssl_ctx и io
            asio::io_context io;
            std::string read_buf;
            asio::ssl::context ssl_ctx(asio::ssl::context::tls_client);
            ssl_ctx.set_options(
                asio::ssl::context::default_workarounds |
                asio::ssl::context::no_sslv2 |
                asio::ssl::context::no_sslv3 |
                asio::ssl::context::no_tlsv1 |
                asio::ssl::context::no_tlsv1_1);
            ssl_ctx.set_verify_mode(asio::ssl::verify_none);

            tcp::resolver resolver(io);
            asio::error_code ec;
            auto endpoints = resolver.resolve(host, std::to_string(port), ec);
            if (ec) {
                return { false, false, "DNS A/AAAA resolve failed for " + host + ": " + ec.message() };
            }

            tcp::socket plain_sock(io);
            std::unique_ptr<asio::ssl::stream<tcp::socket>> tls_sock;
            bool tls_active = false;

            auto cancel_socket = [&]() {
                asio::error_code ign;
                if (tls_active && tls_sock) {
                    tls_sock->lowest_layer().close(ign);
                }
                else if (plain_sock.is_open()) {
                    plain_sock.close(ign);
                }
                };

            auto run_op = [&](auto&& start_op) -> asio::error_code {
                io.restart();
                auto state = std::make_shared<TimeoutState>();

                start_op([state](const asio::error_code& op_ec, auto&&...) {
                    state->ec = op_ec;
                    state->done = true;
                    });

                io.run_for(kIoTimeout);
                if (!state->done) {
                    cancel_socket();
                    io.run_for(std::chrono::milliseconds(500));
                    io.stop();
                    return asio::error::timed_out;
                }
                return state->ec;
                };

            ec = run_op([&](auto cb) {
                asio::async_connect(plain_sock, endpoints, std::move(cb));
                });
            if (ec) {
                return { false, false, "TCP connect failed (" + host + ":" + std::to_string(port) + "): " + ec.message() };
            }

            auto write_all = [&](const std::string& data) -> asio::error_code {
                return run_op([&](auto cb) {
                    if (tls_active) {
                        asio::async_write(*tls_sock, asio::buffer(data), std::move(cb));
                    }
                    else {
                        asio::async_write(plain_sock, asio::buffer(data), std::move(cb));
                    }
                    });
                };

            auto read_reply = [&]() -> std::pair<asio::error_code, SmtpReply> {
                SmtpReply rep;
                while (true) {
                    auto bytes_read = std::make_shared<std::size_t>(0);
                    asio::error_code rec = run_op([&](auto cb) {
                        auto handler = [bytes_read, cb = std::move(cb)](const asio::error_code& e, std::size_t bytes) mutable {
                            *bytes_read = bytes;
                            cb(e);
                            };
                        if (tls_active) {
                            asio::async_read_until(*tls_sock, asio::dynamic_buffer(read_buf, 8192), "\r\n", std::move(handler));
                        }
                        else {
                            asio::async_read_until(plain_sock, asio::dynamic_buffer(read_buf, 8192), "\r\n", std::move(handler));
                        }
                        });
                    if (rec) return { rec, rep };

                    std::size_t n = *bytes_read;
                    if (n < 2 || n > read_buf.size()) {
                        return { asio::error::eof, rep };
                    }

                    std::string line = read_buf.substr(0, n - 2);
                    read_buf.erase(0, n);
                    if (!rep.text.empty()) rep.text += " | ";
                    rep.text += line;

                    if (line.size() >= 3 && std::isdigit(static_cast<unsigned char>(line[0])) &&
                        std::isdigit(static_cast<unsigned char>(line[1])) &&
                        std::isdigit(static_cast<unsigned char>(line[2]))) {
                        rep.code = std::stoi(line.substr(0, 3));
                        if (line.size() == 3 || line[3] == ' ') break;
                    }
                    else {
                        break;
                    }
                }
                return { {}, rep };
                };

            auto send_cmd = [&](const std::string& cmd) -> std::pair<asio::error_code, SmtpReply> {
                auto wec = write_all(cmd + "\r\n");
                if (wec) return { wec,{} };
                return read_reply();
                };

            // 1. Приветствие 220
            auto [gec, greet] = read_reply();
            if (gec || greet.code != 220) {
                return { false, greet.code >= 500, "Greeting failed: " + (gec ? gec.message() : greet.text) };
            }

            // 2. EHLO
            auto [eec, ehlo] = send_cmd("EHLO " + hostname_);
            if (eec || ehlo.code != 250) {
                return { false, ehlo.code >= 500, "EHLO failed: " + (eec ? eec.message() : ehlo.text) };
            }

            // 3. STARTTLS (Gmail и почти все современные серверы его поддерживают)
            std::string ehlo_upper = ehlo.text;
            std::transform(ehlo_upper.begin(), ehlo_upper.end(), ehlo_upper.begin(),
                [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
            if (ehlo_upper.find("STARTTLS") != std::string::npos) {
                auto [tec, trep] = send_cmd("STARTTLS");
                if (!tec && trep.code == 220) {
                    tls_sock = std::make_unique<asio::ssl::stream<tcp::socket>>(std::move(plain_sock), ssl_ctx);
                    SSL_set_tlsext_host_name(tls_sock->native_handle(), host.c_str());

                    asio::error_code hec = run_op([&](auto cb) {
                        tls_sock->async_handshake(asio::ssl::stream_base::client, std::move(cb));
                        });
                    if (hec) {
                        return { false, false, "STARTTLS handshake failed with " + host + ": " + hec.message() };
                    }
                    tls_active = true;
                    read_buf.clear();

                    auto [e2ec, ehlo2] = send_cmd("EHLO " + hostname_);
                    if (e2ec || ehlo2.code != 250) {
                        return { false, ehlo2.code >= 500, "Post-TLS EHLO failed: " + (e2ec ? e2ec.message() : ehlo2.text) };
                    }
                }
            }

            // 4. Авторизация (только если используется Smart Host / Relay)
            if (use_relay_auth) {
                std::string plain_raw;
                plain_raw.push_back('\0');
                plain_raw += relay_.username;
                plain_raw.push_back('\0');
                plain_raw += relay_.password;
                auto [aec, arep] = send_cmd("AUTH PLAIN " + crypto::base64_encode(plain_raw));
                if (aec || arep.code != 235) {
                    return { false, arep.code >= 500, "Relay AUTH failed: " + (aec ? aec.message() : arep.text) };
                }
            }

            // 5. MAIL FROM / RCPT TO / DATA
            auto [mec, mrep] = send_cmd("MAIL FROM:<" + envelope_from + ">");
            if (mec || mrep.code != 250) {
                return { false, mrep.code >= 500, "MAIL FROM rejected: " + (mec ? mec.message() : mrep.text) };
            }

            auto [rec, rrep] = send_cmd("RCPT TO:<" + rcpt_to + ">");
            if (rec || (rrep.code != 250 && rrep.code != 251)) {
                return { false, rrep.code >= 500, "RCPT TO rejected: " + (rec ? rec.message() : rrep.text) };
            }

            auto [dec, drep] = send_cmd("DATA");
            if (dec || drep.code != 354) {
                return { false, drep.code >= 500, "DATA rejected: " + (dec ? dec.message() : drep.text) };
            }

            std::string wire_data = prepare_smtp_data(message_data);
            auto wec = write_all(wire_data);
            if (wec) {
                return { false, false, "DATA write failed: " + wec.message() };
            }

            auto [fec, frep] = read_reply();
            if (fec || frep.code != 250) {
                return { false, frep.code >= 500, "Remote server rejected message: " + (fec ? fec.message() : frep.text) };
            }

            send_cmd("QUIT");
            return { true, false, "" };
        }
        catch (const std::exception& ex) {
            return { false, false, std::string("Exception: ") + ex.what() };
        }
    }



} // namespace minimail