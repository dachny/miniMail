#pragma once
#include <functional>

namespace minimail {

// Запускает сервер либо как Windows Service (без --console), либо в консоли / под systemd
int run_service_host(bool console_mode,
                     std::function<void()> run_loop,
                     std::function<void()> request_stop);

} // namespace minimail