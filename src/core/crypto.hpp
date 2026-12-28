#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

namespace minimail::crypto {

std::string random_hex(std::size_t bytes);
std::string hash_password(const std::string& password);
bool verify_password(const std::string& password, const std::string& stored_hash);

std::string base64_encode(const uint8_t* data, std::size_t len);
std::string base64_encode(std::string_view input);
std::optional<std::string> base64_decode(std::string_view input);

bool generate_self_signed_cert(const std::filesystem::path& cert_path,
                               const std::filesystem::path& key_path,
                               const std::string& common_name);

} // namespace minimail::crypto