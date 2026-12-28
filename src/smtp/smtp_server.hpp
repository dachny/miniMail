#pragma once

#include "core/storage.hpp"
#include <asio.hpp>
#include <asio/ssl.hpp>
#include <cstdint>
#include <string>
#include <string_view>

namespace minimail {

enum class SmtpMode {
    Inbound,               // Порт 25: прием входящих писем (+ опциональный STARTTLS)
    Submission,            // Порт 587: отправка от клиентов / Gmail (STARTTLS + обязательный AUTH)
    SubmissionImplicitTls  // Порт 465: отправка с немедленным TLS + обязательный AUTH
};

class SmtpServer {
public:
    SmtpServer(asio::io_context& io,
               Storage& storage,
               asio::ssl::context* ssl_ctx,
               std::string hostname,
               uint16_t port,
               SmtpMode mode);

    void start();

private:
    asio::awaitable<void> accept_loop();
    asio::awaitable<void> handle_session(asio::ip::tcp::socket socket);

    const char* log_tag() const;
    static std::string extract_email(std::string_view arg);
    static std::string to_upper(std::string_view s);
    static std::string trim(std::string_view s);

    asio::io_context& io_;
    Storage& storage_;
    asio::ssl::context* ssl_ctx_;
    std::string hostname_;
    uint16_t port_;
    SmtpMode mode_;
    asio::ip::tcp::acceptor acceptor_;
};

} // namespace minimail