#pragma once

#include "core/storage.hpp"
#include <atomic>
#include <cstdint>
#include <string>
#include <thread>

namespace minimail {

struct RelayConfig {
    std::string host;
    uint16_t port = 587;
    std::string username;
    std::string password;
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

    std::atomic<bool> stopping_{false};
    std::thread thread_;
};

} // namespace minimail