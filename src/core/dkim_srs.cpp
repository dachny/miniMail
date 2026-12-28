#include "core/dkim_srs.hpp"
#include "core/crypto.hpp"

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <algorithm>
#include <cctype>
#include <ctime>
#include <memory>
#include <set>
#include <utility>
#include <vector>

namespace minimail::dkim_srs {

namespace {

using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

std::string to_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string trim_wsp(std::string_view s) {
    std::size_t a = 0;
    while (a < s.size() && (s[a] == ' ' || s[a] == '\t')) ++a;
    std::size_t b = s.size();
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t')) --b;
    return std::string(s.substr(a, b - a));
}

std::string collapse_wsp(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    bool in_wsp = false;
    for (char c : s) {
        if (c == ' ' || c == '\t') {
            if (!in_wsp) {
                out.push_back(' ');
                in_wsp = true;
            }
        } else {
            out.push_back(c);
            in_wsp = false;
        }
    }
    return out;
}

std::filesystem::path key_path_for(const std::filesystem::path& dkim_dir, const std::string& domain) {
    return dkim_dir / (to_lower(domain) + ".pem");
}

EvpPkeyPtr load_private_key(const std::filesystem::path& path) {
    std::unique_ptr<BIO, decltype(&BIO_free)> bio(
        BIO_new_file(path.string().c_str(), "rb"), &BIO_free);
    if (!bio) return EvpPkeyPtr(nullptr, &EVP_PKEY_free);

    EVP_PKEY* raw = PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr);
    return EvpPkeyPtr(raw, &EVP_PKEY_free);
}

// RFC 6376 section 3.4.4: relaxed body canonicalization
std::string canonicalize_body_relaxed(std::string_view body) {
    std::vector<std::string> lines;
    std::size_t i = 0;
    while (i < body.size()) {
        std::size_t nl = body.find('\n', i);
        std::size_t end = (nl == std::string_view::npos) ? body.size() : nl;
        std::string_view line = body.substr(i, end - i);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);

        // Убираем хвостовые пробелы/табы и схлопываем внутренние последовательности WSP
        while (!line.empty() && (line.back() == ' ' || line.back() == '\t')) {
            line.remove_suffix(1);
        }
        lines.push_back(collapse_wsp(line));

        if (nl == std::string_view::npos) break;
        i = nl + 1;
    }

    // Игнорируем все пустые строки в конце тела
    while (!lines.empty() && lines.back().empty()) {
        lines.pop_back();
    }

    std::string out;
    for (const auto& l : lines) {
        out += l;
        out += "\r\n";
    }
    return out;
}

// RFC 6376 section 3.4.2: relaxed header canonicalization
std::string canonicalize_header_relaxed(const std::string& name, const std::string& raw_value) {
    std::string unfolded;
    unfolded.reserve(raw_value.size());
    for (std::size_t i = 0; i < raw_value.size(); ++i) {
        if (raw_value[i] == '\r' || raw_value[i] == '\n') {
            unfolded.push_back(' ');
        } else {
            unfolded.push_back(raw_value[i]);
        }
    }
    std::string val = trim_wsp(collapse_wsp(unfolded));
    return to_lower(trim_wsp(name)) + ":" + val;
}

struct ParsedHeader {
    std::string lower_name;
    std::string raw_name;
    std::string raw_value;
};

std::vector<ParsedHeader> parse_headers(std::string_view header_block) {
    std::vector<std::string> unfolded_lines;
    std::size_t i = 0;
    while (i < header_block.size()) {
        std::size_t nl = header_block.find('\n', i);
        std::size_t end = (nl == std::string_view::npos) ? header_block.size() : nl;
        std::string_view line = header_block.substr(i, end - i);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);

        if (!line.empty() && (line[0] == ' ' || line[0] == '\t') && !unfolded_lines.empty()) {
            unfolded_lines.back() += "\r\n";
            unfolded_lines.back() += line;
        } else if (!line.empty()) {
            unfolded_lines.emplace_back(line);
        }

        if (nl == std::string_view::npos) break;
        i = nl + 1;
    }

    std::vector<ParsedHeader> out;
    for (const auto& line : unfolded_lines) {
        auto colon = line.find(':');
        if (colon == std::string::npos || colon == 0) continue;
        ParsedHeader h;
        h.raw_name = line.substr(0, colon);
        h.lower_name = to_lower(trim_wsp(h.raw_name));
        h.raw_value = line.substr(colon + 1);
        out.push_back(std::move(h));
    }
    return out;
}

} // namespace

bool ensure_dkim_key(const std::filesystem::path& dkim_dir, const std::string& domain) {
    if (domain.empty()) return false;
    auto path = key_path_for(dkim_dir, domain);
    if (std::filesystem::exists(path)) return true;

    std::filesystem::create_directories(dkim_dir);
    EvpPkeyPtr pkey(EVP_RSA_gen(2048), &EVP_PKEY_free);
    if (!pkey) return false;

    std::unique_ptr<BIO, decltype(&BIO_free)> bio(
        BIO_new_file(path.string().c_str(), "wb"), &BIO_free);
    if (!bio) return false;

    return PEM_write_bio_PrivateKey(bio.get(), pkey.get(), nullptr, nullptr, 0, nullptr, nullptr) == 1;
}

std::optional<std::string> get_dkim_dns_txt(const std::filesystem::path& dkim_dir,
                                            const std::string& domain) {
    if (!ensure_dkim_key(dkim_dir, domain)) return std::nullopt;
    auto pkey = load_private_key(key_path_for(dkim_dir, domain));
    if (!pkey) return std::nullopt;

    int der_len = i2d_PUBKEY(pkey.get(), nullptr);
    if (der_len <= 0) return std::nullopt;

    std::vector<uint8_t> der(static_cast<std::size_t>(der_len));
    unsigned char* ptr = der.data();
    if (i2d_PUBKEY(pkey.get(), &ptr) != der_len) return std::nullopt;

    return "v=DKIM1; k=rsa; p=" + crypto::base64_encode(der.data(), der.size());
}

std::optional<std::string> sign_dkim(const std::string& raw_message,
                                     const std::string& domain,
                                     const std::string& selector,
                                     const std::filesystem::path& dkim_dir) {
    if (!ensure_dkim_key(dkim_dir, domain)) return std::nullopt;
    auto pkey = load_private_key(key_path_for(dkim_dir, domain));
    if (!pkey) return std::nullopt;

    // Разделяем заголовки и тело письма
    std::string_view msg(raw_message);
    std::string_view header_block;
    std::string_view body_block;

    auto sep = msg.find("\r\n\r\n");
    if (sep != std::string_view::npos) {
        header_block = msg.substr(0, sep);
        body_block = msg.substr(sep + 4);
    } else {
        sep = msg.find("\n\n");
        if (sep != std::string_view::npos) {
            header_block = msg.substr(0, sep);
            body_block = msg.substr(sep + 2);
        } else {
            header_block = msg;
            body_block = "";
        }
    }

    // 1. Хэш тела (bh=)
    std::string canon_body = canonicalize_body_relaxed(body_block);
    uint8_t body_md[EVP_MAX_MD_SIZE]{};
    unsigned int body_md_len = 0;
    if (EVP_Digest(canon_body.data(), canon_body.size(), body_md, &body_md_len, EVP_sha256(), nullptr) != 1) {
        return std::nullopt;
    }
    std::string bh_b64 = crypto::base64_encode(body_md, body_md_len);

    // 2. Выбираем заголовки для подписи (снизу вверх по RFC 6376)
    static const std::set<std::string> kSignCandidates = {
        "from", "to", "subject", "date", "message-id", "mime-version", "content-type", "reply-to"
    };

    auto headers = parse_headers(header_block);
    std::vector<std::string> signed_names;
    std::string signing_input;

    for (auto it = headers.rbegin(); it != headers.rend(); ++it) {
        if (kSignCandidates.contains(it->lower_name)) {
            signed_names.push_back(it->lower_name);
            signing_input += canonicalize_header_relaxed(it->raw_name, it->raw_value);
            signing_input += "\r\n";
        }
    }
    if (signed_names.empty()) return std::nullopt;

    std::string h_list;
    for (std::size_t i = 0; i < signed_names.size(); ++i) {
        if (i > 0) h_list += ":";
        h_list += signed_names[i];
    }

    // 3. Собираем шаблон DKIM-Signature с пустым b=
    std::string dkim_val =
        "v=1; a=rsa-sha256; c=relaxed/relaxed; d=" + to_lower(domain) +
        "; s=" + selector +
        "; t=" + std::to_string(static_cast<long long>(std::time(nullptr))) +
        "; h=" + h_list +
        "; bh=" + bh_b64 +
        "; b=";

    // Последний заголовок (DKIM-Signature) канонизируется без завершающего CRLF
    signing_input += canonicalize_header_relaxed("DKIM-Signature", dkim_val);

    // 4. Подпись RSA-SHA256
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!ctx) return std::nullopt;

    if (EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, pkey.get()) != 1) return std::nullopt;
    if (EVP_DigestSignUpdate(ctx.get(), signing_input.data(), signing_input.size()) != 1) return std::nullopt;

    std::size_t sig_len = 0;
    if (EVP_DigestSignFinal(ctx.get(), nullptr, &sig_len) != 1) return std::nullopt;

    std::vector<uint8_t> sig(sig_len);
    if (EVP_DigestSignFinal(ctx.get(), sig.data(), &sig_len) != 1) return std::nullopt;
    sig.resize(sig_len);

    std::string b_b64 = crypto::base64_encode(sig.data(), sig.size());
    return "DKIM-Signature: " + dkim_val + b_b64 + "\r\n" + raw_message;
}

std::string srs0_rewrite(const std::string& original_from,
                         const std::string& forward_domain,
                         const std::string& secret) {
    if (original_from.empty() || forward_domain.empty()) return original_from;

    auto at = original_from.rfind('@');
    if (at == std::string::npos || at == 0 || at + 1 >= original_from.size()) {
        return original_from;
    }

    std::string orig_local = original_from.substr(0, at);
    std::string orig_domain = to_lower(original_from.substr(at + 1));
    std::string fwd_dom = to_lower(forward_domain);

    // Если домен отправителя уже совпадает с нашим — переписывать не нужно
    if (orig_domain == fwd_dom) return original_from;

    // 2-символьный base32-штамп дня (mod 1024)
    static constexpr char kBase32[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    uint32_t days = static_cast<uint32_t>(std::time(nullptr) / 86400);
    std::string ts;
    ts.push_back(kBase32[(days >> 5) & 31]);
    ts.push_back(kBase32[days & 31]);

    // 4-символьный HMAC-SHA256 тег
    std::string mac_input = to_lower(ts + orig_domain + orig_local);
    uint8_t mac[EVP_MAX_MD_SIZE]{};
    unsigned int mac_len = 0;
    HMAC(EVP_sha256(),
         secret.data(),
         static_cast<int>(secret.size()),
         reinterpret_cast<const unsigned char*>(mac_input.data()),
         mac_input.size(),
         mac,
         &mac_len);

    std::string hash4;
    if (mac_len >= 4) {
        for (int i = 0; i < 4; ++i) {
            hash4.push_back(kBase32[mac[i] & 31]);
        }
    } else {
        hash4 = "AAAA";
    }

    // Экранируем потенциально проблемные символы в local-part
    std::string safe_local;
    for (char c : orig_local) {
        if (std::isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '_' || c == '-' || c == '+') {
            safe_local.push_back(c);
        } else {
            safe_local.push_back('_');
        }
    }

    return "SRS0=" + hash4 + "=" + ts + "=" + orig_domain + "=" + safe_local + "@" + fwd_dom;
}

} // namespace minimail::dkim_srs