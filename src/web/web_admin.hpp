#pragma once

#include "core/storage.hpp"
#include <httplib.h>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>

namespace minimail {

class WebAdmin {
public:
    WebAdmin(Storage& storage,
             std::string bind_ip,
             uint16_t port,
             std::filesystem::path webui_dir);
    ~WebAdmin();

    void start();
    void stop();

private:
    struct Session {
        std::string username;
        std::chrono::steady_clock::time_point last_seen;
    };

    struct LoginLimit {
        int fails = 0;
        std::chrono::steady_clock::time_point locked_until{};
    };

    void setup_routes();
    static std::optional<std::string> extract_cookie(const std::string& header, const std::string& name);
    std::optional<std::string> authenticate_request(const httplib::Request& req);
    std::string create_session(const std::string& username);
    void destroy_session(const std::string& token);
    void clear_other_sessions(const std::string& keep_token);
    static void set_session_cookie(httplib::Response& res, const std::string& token);
    static void clear_session_cookie(httplib::Response& res);

    Storage& storage_;
    std::string bind_ip_;
    uint16_t port_;
    std::filesystem::path webui_dir_;
    httplib::Server server_;
    std::thread thread_;
    std::atomic<bool> stopping_{false};

    std::mutex auth_mtx_;
    std::unordered_map<std::string, Session> sessions_;
    std::unordered_map<std::string, LoginLimit> login_limits_;
};

} // namespace minimail