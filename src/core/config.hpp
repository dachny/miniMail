#pragma once

#include "smtp/outbound_worker.hpp"

#include <nlohmann/json.hpp>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>

namespace minimail {

struct ServerConfig {
    std::string hostname = "mail.example.local";
    std::string data_dir;      // пусто = автовыбор (./data в --console или системная папка)
    std::string dkim_selector = "s1";

    uint16_t smtp_port = 25;
    uint16_t submission_port = 587;
    uint16_t smtps_port = 465;

    std::string web_ip = "127.0.0.1";
    uint16_t web_port = 8080;

    std::string cert_file;     // пусто = <data_dir>/certs/fullchain.pem
    std::string key_file;      // пусто = <data_dir>/certs/privkey.pem

    RelayConfig relay{};
};

struct ConfigLoadResult {
    enum class Status { Loaded, Created, Error };
    Status status = Status::Loaded;
    std::filesystem::path path;
    std::string error;
};

inline nlohmann::json config_to_json(const ServerConfig& cfg) {
    return nlohmann::json{
        {"hostname", cfg.hostname},
        {"data_dir", cfg.data_dir},
        {"dkim_selector", cfg.dkim_selector},
        {"ports", {
            {"smtp", cfg.smtp_port},
            {"submission", cfg.submission_port},
            {"smtps", cfg.smtps_port}
        }},
        {"web", {
            {"bind_ip", cfg.web_ip},
            {"port", cfg.web_port}
        }},
        {"tls", {
            {"cert_file", cfg.cert_file},
            {"key_file", cfg.key_file}
        }},
        {"relay", {
            {"host", cfg.relay.host},
            {"port", cfg.relay.port},
            {"username", cfg.relay.username},
            {"password", cfg.relay.password}
        }}
    };
}

inline ConfigLoadResult load_or_create_config(const std::filesystem::path& path,
                                              ServerConfig& cfg,
                                              bool create_if_missing = true) {
    ConfigLoadResult res;
    res.path = path;

    std::error_code ec;
    if (!std::filesystem::exists(path, ec)) {
        if (!create_if_missing) {
            res.status = ConfigLoadResult::Status::Error;
            res.error = "Config file not found: " + path.string();
            return res;
        }
        if (path.has_parent_path()) {
            std::filesystem::create_directories(path.parent_path(), ec);
        }
        std::ofstream ofs(path);
        if (!ofs) {
            res.status = ConfigLoadResult::Status::Error;
            res.error = "Cannot write default config to " + path.string();
            return res;
        }
        ofs << config_to_json(cfg).dump(2) << "\n";
        res.status = ConfigLoadResult::Status::Created;
        return res;
    }

    try {
        std::ifstream ifs(path);
        if (!ifs) {
            res.status = ConfigLoadResult::Status::Error;
            res.error = "Cannot open config file: " + path.string();
            return res;
        }

        auto j = nlohmann::json::parse(ifs);

        cfg.hostname      = j.value("hostname", cfg.hostname);
        cfg.data_dir      = j.value("data_dir", cfg.data_dir);
        cfg.dkim_selector = j.value("dkim_selector", cfg.dkim_selector);

        if (j.contains("ports") && j["ports"].is_object()) {
            const auto& p = j["ports"];
            cfg.smtp_port       = p.value("smtp", cfg.smtp_port);
            cfg.submission_port = p.value("submission", cfg.submission_port);
            cfg.smtps_port      = p.value("smtps", cfg.smtps_port);
        }

        if (j.contains("web") && j["web"].is_object()) {
            const auto& w = j["web"];
            cfg.web_ip   = w.value("bind_ip", cfg.web_ip);
            cfg.web_port = w.value("port", cfg.web_port);
        }

        if (j.contains("tls") && j["tls"].is_object()) {
            const auto& t = j["tls"];
            cfg.cert_file = t.value("cert_file", cfg.cert_file);
            cfg.key_file  = t.value("key_file", cfg.key_file);
        }

        if (j.contains("relay") && j["relay"].is_object()) {
            const auto& r = j["relay"];
            cfg.relay.host     = r.value("host", cfg.relay.host);
            cfg.relay.port     = r.value("port", cfg.relay.port);
            cfg.relay.username = r.value("username", cfg.relay.username);
            cfg.relay.password = r.value("password", cfg.relay.password);
        }

        res.status = ConfigLoadResult::Status::Loaded;
    } catch (const std::exception& ex) {
        res.status = ConfigLoadResult::Status::Error;
        res.error = std::string("Failed to parse ") + path.string() + ": " + ex.what();
    }

    return res;
}

} // namespace minimail