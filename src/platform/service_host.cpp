#include "platform/service_host.hpp"

#ifdef _WIN32
#include <windows.h>

namespace minimail {
namespace {
SERVICE_STATUS g_status{};
SERVICE_STATUS_HANDLE g_handle = nullptr;
std::function<void()> g_run;
std::function<void()> g_stop;

void WINAPI service_ctrl_handler(DWORD ctrl) {
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) {
        g_status.dwCurrentState = SERVICE_STOP_PENDING;
        SetServiceStatus(g_handle, &g_status);
        if (g_stop) g_stop();
    }
}

void WINAPI service_main(DWORD, LPWSTR*) {
    g_handle = RegisterServiceCtrlHandlerW(L"MiniMailServer", service_ctrl_handler);
    if (!g_handle) return;

    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    g_status.dwCurrentState = SERVICE_RUNNING;
    SetServiceStatus(g_handle, &g_status);

    if (g_run) g_run();

    g_status.dwCurrentState = SERVICE_STOPPED;
    SetServiceStatus(g_handle, &g_status);
}
} // namespace

int run_service_host(bool console_mode,
                     std::function<void()> run_loop,
                     std::function<void()> request_stop) {
    if (console_mode) {
        run_loop();
        return 0;
    }
    g_run = std::move(run_loop);
    g_stop = std::move(request_stop);

    wchar_t name[] = L"MiniMailServer";
    SERVICE_TABLE_ENTRYW table[] = {
        {name, service_main},
        {nullptr, nullptr}
    };
    if (!StartServiceCtrlDispatcherW(table)) {
        // Если запущено напрямую двойным кликом, а не через SCM — работаем в консольном режиме
        g_run();
    }
    return 0;
}

} // namespace minimail

#else

namespace minimail {
// На Ubuntu Linux systemd управляет процессом напрямую через Type=simple и SIGTERM
int run_service_host(bool,
                     std::function<void()> run_loop,
                     std::function<void()>) {
    run_loop();
    return 0;
}
} // namespace minimail

#endif