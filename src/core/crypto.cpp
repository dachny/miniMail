#include "core/crypto.hpp"

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <array>
#include <cctype>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <vector>

namespace minimail::crypto {

namespace {

constexpr int kPbkdf2Iterations = 210000;
constexpr std::size_t kSaltBytes = 16;
constexpr std::size_t kHashBytes = 32;

std::string to_hex(const std::vector<uint8_t>& data) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (uint8_t b : data) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0x0F]);
    }
    return out;
}

std::optional<std::vector<uint8_t>> from_hex(const std::string& hex) {
    if (hex.size() % 2 != 0) return std::nullopt;
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);

    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };

    for (std::size_t i = 0; i < hex.size(); i += 2) {
        int hi = nibble(hex[i]);
        int lo = nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) return std::nullopt;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

} // namespace

std::string random_hex(std::size_t bytes) {
    std::vector<uint8_t> buf(bytes);
    if (RAND_bytes(buf.data(), static_cast<int>(buf.size())) != 1) {
        throw std::runtime_error("OpenSSL RAND_bytes failed");
    }
    return to_hex(buf);
}

std::string hash_password(const std::string& password) {
    std::vector<uint8_t> salt(kSaltBytes);
    if (RAND_bytes(salt.data(), static_cast<int>(salt.size())) != 1) {
        throw std::runtime_error("OpenSSL RAND_bytes failed");
    }

    std::vector<uint8_t> derived(kHashBytes);
    if (PKCS5_PBKDF2_HMAC(
            password.data(),
            static_cast<int>(password.size()),
            salt.data(),
            static_cast<int>(salt.size()),
            kPbkdf2Iterations,
            EVP_sha256(),
            static_cast<int>(derived.size()),
            derived.data()) != 1) {
        throw std::runtime_error("OpenSSL PKCS5_PBKDF2_HMAC failed");
    }

    return "pbkdf2_sha256$" + std::to_string(kPbkdf2Iterations) + "$" + to_hex(salt) + "$" + to_hex(derived);
}

bool verify_password(const std::string& password, const std::string& stored_hash) {
    std::vector<std::string> parts;
    std::stringstream ss(stored_hash);
    std::string item;
    while (std::getline(ss, item, '$')) {
        parts.push_back(item);
    }
    if (parts.size() != 4 || parts[0] != "pbkdf2_sha256") return false;

    int iterations = 0;
    try {
        iterations = std::stoi(parts[1]);
    } catch (...) {
        return false;
    }
    if (iterations < 1000 || iterations > 2000000) return false;

    auto salt = from_hex(parts[2]);
    auto expected = from_hex(parts[3]);
    if (!salt || !expected || salt->empty() || expected->empty()) return false;

    std::vector<uint8_t> derived(expected->size());
    if (PKCS5_PBKDF2_HMAC(
            password.data(),
            static_cast<int>(password.size()),
            salt->data(),
            static_cast<int>(salt->size()),
            iterations,
            EVP_sha256(),
            static_cast<int>(derived.size()),
            derived.data()) != 1) {
        return false;
    }

    return CRYPTO_memcmp(derived.data(), expected->data(), derived.size()) == 0;
}

std::string base64_encode(const uint8_t* data, std::size_t len) {
    static constexpr char kChars[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((len + 2) / 3) * 4);

    for (std::size_t i = 0; i < len; i += 3) {
        uint32_t v = static_cast<uint32_t>(data[i]) << 16;
        if (i + 1 < len) v |= static_cast<uint32_t>(data[i + 1]) << 8;
        if (i + 2 < len) v |= static_cast<uint32_t>(data[i + 2]);

        out.push_back(kChars[(v >> 18) & 0x3F]);
        out.push_back(kChars[(v >> 12) & 0x3F]);
        out.push_back(i + 1 < len ? kChars[(v >> 6) & 0x3F] : '=');
        out.push_back(i + 2 < len ? kChars[v & 0x3F] : '=');
    }
    return out;
}

std::string base64_encode(std::string_view input) {
    return base64_encode(reinterpret_cast<const uint8_t*>(input.data()), input.size());
}

std::optional<std::string> base64_decode(std::string_view input) {
    static constexpr std::array<int8_t, 256> kTable = [] {
        std::array<int8_t, 256> t{};
        t.fill(-1);
        for (int i = 0; i < 26; ++i) t[static_cast<unsigned char>('A' + i)] = static_cast<int8_t>(i);
        for (int i = 0; i < 26; ++i) t[static_cast<unsigned char>('a' + i)] = static_cast<int8_t>(26 + i);
        for (int i = 0; i < 10; ++i) t[static_cast<unsigned char>('0' + i)] = static_cast<int8_t>(52 + i);
        t[static_cast<unsigned char>('+')] = 62;
        t[static_cast<unsigned char>('/')] = 63;
        return t;
    }();

    std::string clean;
    clean.reserve(input.size());
    for (char c : input) {
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        clean.push_back(c);
    }
    if (clean.size() % 4 != 0) return std::nullopt;

    std::string out;
    out.reserve((clean.size() / 4) * 3);

    for (std::size_t i = 0; i < clean.size(); i += 4) {
        bool pad2 = (clean[i + 2] == '=');
        bool pad3 = (clean[i + 3] == '=');
        if (pad2 && !pad3) return std::nullopt;

        int v0 = kTable[static_cast<unsigned char>(clean[i])];
        int v1 = kTable[static_cast<unsigned char>(clean[i + 1])];
        int v2 = pad2 ? 0 : kTable[static_cast<unsigned char>(clean[i + 2])];
        int v3 = pad3 ? 0 : kTable[static_cast<unsigned char>(clean[i + 3])];
        if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) return std::nullopt;

        uint32_t triple = (static_cast<uint32_t>(v0) << 18) |
                          (static_cast<uint32_t>(v1) << 12) |
                          (static_cast<uint32_t>(v2) << 6) |
                          static_cast<uint32_t>(v3);

        out.push_back(static_cast<char>((triple >> 16) & 0xFF));
        if (!pad2) out.push_back(static_cast<char>((triple >> 8) & 0xFF));
        if (!pad3) out.push_back(static_cast<char>(triple & 0xFF));
    }
    return out;
}

bool generate_self_signed_cert(const std::filesystem::path& cert_path,
                               const std::filesystem::path& key_path,
                               const std::string& common_name) {
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pkey(EVP_RSA_gen(2048), &EVP_PKEY_free);
    if (!pkey) return false;

    std::unique_ptr<X509, decltype(&X509_free)> x509(X509_new(), &X509_free);
    if (!x509) return false;

    X509_set_version(x509.get(), 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x509.get()), 1);
    X509_gmtime_adj(X509_getm_notBefore(x509.get()), 0);
    X509_gmtime_adj(X509_getm_notAfter(x509.get()), 365L * 24 * 3600);
    X509_set_pubkey(x509.get(), pkey.get());

    X509_NAME* name = X509_get_subject_name(x509.get());
    X509_NAME_add_entry_by_txt(
        name, "CN", MBSTRING_ASC,
        reinterpret_cast<const unsigned char*>(common_name.c_str()), -1, -1, 0);
    X509_set_issuer_name(x509.get(), name);

    if (X509_sign(x509.get(), pkey.get(), EVP_sha256()) == 0) return false;

    std::filesystem::create_directories(cert_path.parent_path());
    std::filesystem::create_directories(key_path.parent_path());

    std::unique_ptr<BIO, decltype(&BIO_free)> key_bio(
        BIO_new_file(key_path.string().c_str(), "wb"), &BIO_free);
    if (!key_bio) return false;
    if (PEM_write_bio_PrivateKey(key_bio.get(), pkey.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1) {
        return false;
    }

    std::unique_ptr<BIO, decltype(&BIO_free)> cert_bio(
        BIO_new_file(cert_path.string().c_str(), "wb"), &BIO_free);
    if (!cert_bio) return false;
    if (PEM_write_bio_X509(cert_bio.get(), x509.get()) != 1) {
        return false;
    }
    return true;
}

} // namespace minimail::crypto