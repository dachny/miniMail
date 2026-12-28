#include "core/config.hpp"
#include "core/crypto.hpp"
#include "core/storage.hpp"
#include "platform/service_host.hpp"
#include "smtp/outbound_worker.hpp"
#include "smtp/smtp_server.hpp"
#include "web/web_admin.hpp"

#include <asio.hpp>
#include <asio/ssl.hpp>
#include <csignal>
#include <filesystem>
#include <iostream>
#include <memory>
#include <optional>
#include <string>

int main(int argc, char* argv[]) {
    bool console_mode = false;
    std::optional<std::filesystem::path> config_arg;
    std::optional<std::string> hostname_arg;
    std::optional<std::string> dkim_selector_arg;
    std::optional<std::string> web_ip_arg;
    std::optional<uint16_t> web_port_arg;
    std::optional<uint16_t> smtp_port_arg;
    std::optional<uint16_t> submission_port_arg;
    std::optional<uint16_t> smtps_port_arg;
    std::optional<std::filesystem::path> data_dir_arg;
    std::optional<std::filesystem::path> cert_arg;
    std::optional<std::filesystem::path> key_arg;
    std::optional<std::string> relay_host_arg;
    std::optional<uint16_t> relay_port_arg;
    std::optional<std::string> relay_user_arg;
    std::optional<std::string> relay_pass_arg;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--console") {
            console_mode = true;
        } else if (arg == "--config" && i + 1 < argc) {
            config_arg = argv[++i];
        } else if (arg == "--smtp-port" && i + 1 < argc) {
            smtp_port_arg = static_cast<uint16_t>(std::stoi(argv[++i]));
        } else if (arg == "--submission-port" && i + 1 < argc) {
            submission_port_arg = static_cast<uint16_t>(std::stoi(argv[++i]));
        } else if (arg == "--smtps-port" && i + 1 < argc) {
            smtps_port_arg = static_cast<uint16_t>(std::stoi(argv[++i]));
        } else if (arg == "--web-ip" && i + 1 < argc) {
            web_ip_arg = argv[++i];
        } else if (arg == "--web-port" && i + 1 < argc) {
            web_port_arg = static_cast<uint16_t>(std::stoi(argv[++i]));
        } else if (arg == "--data" && i + 1 < argc) {
            data_dir_arg = argv[++i];
        } else if (arg == "--cert" && i + 1 < argc) {
            cert_arg = argv[++i];
        } else if (arg == "--key" && i + 1 < argc) {
            key_arg = argv[++i];
        } else if (arg == "--hostname" && i + 1 < argc) {
            hostname_arg = argv[++i];
        } else if (arg == "--dkim-selector" && i + 1 < argc) {
            dkim_selector_arg = argv[++i];
        } else if (arg == "--relay-host" && i + 1 < argc) {
            relay_host_arg = argv[++i];
        } else if (arg == "--relay-port" && i + 1 < argc) {
            relay_port_arg = static_cast<uint16_t>(std::stoi(argv[++i]));
        } else if (arg == "--relay-user" && i + 1 < argc) {
            relay_user_arg = argv[++i];
        } else if (arg == "--relay-pass" && i + 1 < argc) {
            relay_pass_arg = argv[++i];
        }
    }

#ifdef _WIN32
    std::filesystem::path system_data_dir = "C:/ProgramData/MiniMail";
#else
    std::filesystem::path system_data_dir = "/var/lib/minimail";
#endif

    auto exe_dir = std::filesystem::weakly_canonical(argv[0]).parent_path();
    auto webui_dir = exe_dir / "webui";

    std::filesystem::path default_data_dir = data_dir_arg.value_or(
        console_mode ? (std::filesystem::current_path() / "data") : system_data_dir);

    // 1. Базовые значения по умолчанию (зависят от режима запуска)
    minimail::ServerConfig cfg;
    cfg.smtp_port       = console_mode ? 2525 : 25;
    cfg.submission_port = console_mode ? 2587 : 587;
    cfg.smtps_port      = console_mode ? 2465 : 465;

    // 2. Поиск и загрузка config.json
    std::filesystem::path cfg_path;
    if (config_arg) {
        cfg_path = *config_arg;
    } else if (std::filesystem::exists(exe_dir / "config.json")) {
        cfg_path = exe_dir / "config.json";
    } else {
        cfg_path = default_data_dir / "config.json";
    }

    auto cfg_res = minimail::load_or_create_config(cfg_path, cfg, !config_arg.has_value());

    // 3. Аргументы командной строки перекрывают config.json
    if (hostname_arg)        cfg.hostname        = *hostname_arg;
    if (dkim_selector_arg)   cfg.dkim_selector   = *dkim_selector_arg;
    if (web_ip_arg)          cfg.web_ip          = *web_ip_arg;
    if (web_port_arg)        cfg.web_port        = *web_port_arg;
    if (smtp_port_arg)       cfg.smtp_port       = *smtp_port_arg;
    if (submission_port_arg) cfg.submission_port = *submission_port_arg;
    if (smtps_port_arg)      cfg.smtps_port      = *smtps_port_arg;
    if (data_dir_arg)        cfg.data_dir        = data_dir_arg->string();
    if (cert_arg)            cfg.cert_file       = cert_arg->string();
    if (key_arg)             cfg.key_file        = key_arg->string();
    if (relay_host_arg)      cfg.relay.host      = *relay_host_arg;
    if (relay_port_arg)      cfg.relay.port      = *relay_port_arg;
    if (relay_user_arg)      cfg.relay.username  = *relay_user_arg;
    if (relay_pass_arg)      cfg.relay.password  = *relay_pass_arg;

    std::filesystem::path data_dir = cfg.data_dir.empty()
        ? default_data_dir
        : std::filesystem::path(cfg.data_dir);

    std::filesystem::path cert_path = cfg.cert_file.empty()
        ? (data_dir / "certs" / "fullchain.pem")
        : std::filesystem::path(cfg.cert_file);

    std::filesystem::path key_path = cfg.key_file.empty()
        ? (data_dir / "certs" / "privkey.pem")
        : std::filesystem::path(cfg.key_file);

    try {
        minimail::Storage storage(data_dir);

        if (cfg_res.status == minimail::ConfigLoadResult::Status::Loaded) {
            storage.log("CORE", "ok", "Loaded config: " + cfg_res.path.string());
        } else if (cfg_res.status == minimail::ConfigLoadResult::Status::Created) {
            storage.log("CORE", "info", "Created default config: " + cfg_res.path.string());
        } else {
            storage.log("CORE", "warn", cfg_res.error + " (using defaults/CLI args)");
        }

        asio::io_context io;

        // В режиме --console автоматически создаем dev-сертификат, если его еще нет
        if (console_mode && (!std::filesystem::exists(cert_path) || !std::filesystem::exists(key_path))) {
            if (minimail::crypto::generate_self_signed_cert(cert_path, key_path, cfg.hostname)) {
                storage.log("CORE", "warn", "Generated self-signed dev TLS cert in " + cert_path.parent_path().string());
            } else {
                storage.log("CORE", "err", "Failed to generate self-signed dev TLS cert");
            }
        }

        std::unique_ptr<asio::ssl::context> ssl_ctx;
        if (std::filesystem::exists(cert_path) && std::filesystem::exists(key_path)) {
            ssl_ctx = std::make_unique<asio::ssl::context>(asio::ssl::context::tls_server);
            ssl_ctx->set_options(
                asio::ssl::context::default_workarounds |
                asio::ssl::context::no_sslv2 |
                asio::ssl::context::no_sslv3 |
                asio::ssl::context::no_tlsv1 |
                asio::ssl::context::no_tlsv1_1 |
                asio::ssl::context::single_dh_use);
            ssl_ctx->use_certificate_chain_file(cert_path.string());
            ssl_ctx->use_private_key_file(key_path.string(), asio::ssl::context::pem);
            storage.log("CORE", "ok", "Loaded TLS certificate: " + cert_path.string());
        } else {
            storage.log("CORE", "warn",
                        "TLS cert/key not found in " + cert_path.parent_path().string() +
                        " — STARTTLS and SMTPS disabled");
        }

        minimail::SmtpServer smtp_in(
            io, storage, ssl_ctx.get(), cfg.hostname, cfg.smtp_port, minimail::SmtpMode::Inbound);

        std::unique_ptr<minimail::SmtpServer> smtp_sub;
        if (cfg.submission_port > 0) {
            smtp_sub = std::make_unique<minimail::SmtpServer>(
                io, storage, ssl_ctx.get(), cfg.hostname, cfg.submission_port, minimail::SmtpMode::Submission);
        }

        std::unique_ptr<minimail::SmtpServer> smtp_tls;
        if (cfg.smtps_port > 0 && ssl_ctx) {
            smtp_tls = std::make_unique<minimail::SmtpServer>(
                io, storage, ssl_ctx.get(), cfg.hostname, cfg.smtps_port, minimail::SmtpMode::SubmissionImplicitTls);
        }

        minimail::OutboundWorker outbound(storage, cfg.hostname, cfg.dkim_selector, cfg.relay);
        minimail::WebAdmin web(storage, cfg.web_ip, cfg.web_port, webui_dir);

        asio::signal_set signals(io, SIGINT, SIGTERM);
        signals.async_wait([&](const asio::error_code&, int) {
            storage.log("CORE", "info", "Shutting down...");
            web.stop();
            io.stop();
        });

        auto run_loop = [&] {
            smtp_in.start();
            if (smtp_sub) smtp_sub->start();
            if (smtp_tls) smtp_tls->start();
            outbound.start();
            web.start();
            io.run();
            web.stop();
            outbound.stop();
        };

        auto request_stop = [&] {
            asio::post(io, [&] {
                web.stop();
                io.stop();
            });
        };

        return minimail::run_service_host(console_mode, run_loop, request_stop);
    } catch (const std::exception& ex) {
        std::cerr << "Fatal error: " << ex.what() << "\n";
        return 1;
    }
}