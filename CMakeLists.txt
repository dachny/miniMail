cmake_minimum_required(VERSION 3.25)
project(MiniMail VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC AND MINIMAIL_STATIC_RUNTIME)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

find_package(asio CONFIG REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(unofficial-sqlite3 CONFIG REQUIRED)
find_package(httplib CONFIG REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)

add_executable(minimaild
    src/main.cpp
    src/core/crypto.cpp
    src/core/dns_mx.cpp
    src/core/dkim_srs.cpp
    src/core/storage.cpp
    src/smtp/smtp_server.cpp
    src/smtp/outbound_worker.cpp
    src/web/web_admin.cpp
    src/platform/service_host.cpp
)

target_include_directories(minimaild PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)

target_link_libraries(minimaild PRIVATE
    asio::asio
    OpenSSL::SSL
    OpenSSL::Crypto
    unofficial::sqlite3::sqlite3
    httplib::httplib
    nlohmann_json::nlohmann_json
)

target_compile_definitions(minimaild PRIVATE CPPHTTPLIB_OPENSSL_SUPPORT)

if(WIN32)
    target_compile_definitions(minimaild PRIVATE
        _WIN32_WINNT=0x0A00
        WIN32_LEAN_AND_MEAN
        NOMINMAX
    )
    target_link_libraries(minimaild PRIVATE ws2_32 crypt32 dnsapi)
else()
    find_package(Threads REQUIRED)
    target_link_libraries(minimaild PRIVATE Threads::Threads resolv)
endif()

add_custom_command(TARGET minimaild POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_directory
        "${CMAKE_CURRENT_SOURCE_DIR}/webui"
        "$<TARGET_FILE_DIR:minimaild>/webui"
)

if(UNIX AND NOT APPLE)
    install(TARGETS minimaild RUNTIME DESTINATION /opt/minimail)
    install(DIRECTORY webui DESTINATION /opt/minimail)
    install(FILES packaging/linux/minimail.service DESTINATION /etc/systemd/system)

    set(CPACK_GENERATOR "DEB")
    set(CPACK_PACKAGE_NAME "minimail")
    set(CPACK_DEBIAN_PACKAGE_MAINTAINER "MiniMail Admin")
    set(CPACK_DEBIAN_PACKAGE_DESCRIPTION "Lightweight self-hosted C++20 mail server")
    include(CPack)
endif()

