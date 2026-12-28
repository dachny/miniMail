#pragma once

#include <filesystem>
#include <optional>
#include <string>

namespace minimail::dkim_srs {

// Создает RSA-2048 ключ data/dkim/<domain>.pem, если его еще нет
bool ensure_dkim_key(const std::filesystem::path& dkim_dir, const std::string& domain);

// Возвращает готовую TXT-запись для регистратора: "v=DKIM1; k=rsa; p=..."
std::optional<std::string> get_dkim_dns_txt(const std::filesystem::path& dkim_dir,
                                            const std::string& domain);

// Подписывает сырое письмо заголовком DKIM-Signature (rsa-sha256, relaxed/relaxed)
std::optional<std::string> sign_dkim(const std::string& raw_message,
                                     const std::string& domain,
                                     const std::string& selector,
                                     const std::filesystem::path& dkim_dir);

// Перезаписывает конвертный MAIL FROM по схеме SRS0 для прохождения SPF при пересылке в Gmail
std::string srs0_rewrite(const std::string& original_from,
                         const std::string& forward_domain,
                         const std::string& secret);

} // namespace minimail::dkim_srs