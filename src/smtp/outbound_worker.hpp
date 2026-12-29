#pragma once

#include "core/storage.hpp"
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <string>
#include <thread>

namespace minimail {

    struct RelayConfig {
        std::string host;
        uint16_t port = 587;
        std::string username;
        std::string password;
    };

    struct GmailApiConfig {
        std::string target_email;
        std::string client_id;
        std::string client_secret;
        std::string refresh_token;

        bool enabled() const {
            return !target_email.empty() && !client_id.empty() &&
                !client_secret.empty() && !refresh_token.empty();
        }
    };

    class OutboundWorker {
    public:
        OutboundWorker(Storage& storage,
            std::string hostname,
            std::string dkim_selector = "s1",
            RelayConfig relay = {});
        ~OutboundWorker();

        void start();
        void stop();

    private:
        struct DeliveryResult {
            bool success = false;
            bool permanent = false;
            std::string error;
        };

        void run_loop();
        void process_item(const QueueItem& item);
        bool is_local_domain(const std::string& domain);

        void maybe_reload_gmail_config();
        bool ensure_gmail_access_token(bool force_refresh, std::string& err_out);
        DeliveryResult deliver_via_gmail_api(int64_t queue_id,
            const std::string& rcpt_to,
            const std::string& raw_message);

        DeliveryResult deliver_to_host(const std::string& host,
            uint16_t port,
            const std::string& envelope_from,
            const std::string& rcpt_to,
            const std::string& message_data,
            bool use_relay_auth);

        Storage& storage_;
        std::string hostname_;
        std::string dkim_selector_;
        RelayConfig relay_;
        std::string srs_secret_;

        GmailApiConfig gmail_cfg_;
        std::filesystem::file_time_type gmail_cfg_mtime_{};
        bool gmail_cfg_loaded_ = false;
        std::string gmail_access_token_;
        std::chrono::steady_clock::time_point gmail_token_expiry_{};

        std::atomic<bool> stopping_{ false };
        std::thread thread_;
    };

} // namespace minimail

