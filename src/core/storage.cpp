#include "core/storage.hpp"
#include "core/crypto.hpp"

#include <chrono>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>

namespace minimail {

Storage::Storage(const std::filesystem::path& data_dir) : data_dir_(data_dir) {
    std::filesystem::create_directories(data_dir_ / "mail");
    std::filesystem::create_directories(data_dir_ / "queue");
    std::filesystem::create_directories(data_dir_ / "certs");
    std::filesystem::create_directories(data_dir_ / "dkim");

    auto db_path = (data_dir_ / "minimail.db").string();
    if (sqlite3_open(db_path.c_str(), &db_) != SQLITE_OK) {
        throw std::runtime_error("Cannot open SQLite DB: " + std::string(sqlite3_errmsg(db_)));
    }

    exec_sql("PRAGMA journal_mode=WAL;");
    exec_sql("PRAGMA foreign_keys=ON;");

    exec_sql(R"(
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS domains (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS mailboxes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            address TEXT UNIQUE NOT NULL,
            domain TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            forward_to TEXT DEFAULT '',
            srs_enabled INTEGER NOT NULL DEFAULT 1,
            keep_local_copy INTEGER NOT NULL DEFAULT 1,
            enabled INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS outbound_queue (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            mail_from TEXT NOT NULL,
            rcpt_to TEXT NOT NULL,
            eml_path TEXT NOT NULL,
            srs_rewrite INTEGER NOT NULL DEFAULT 0,
            srs_domain TEXT NOT NULL DEFAULT '',
            attempts INTEGER NOT NULL DEFAULT 0,
            next_attempt INTEGER NOT NULL DEFAULT 0,
            last_error TEXT DEFAULT '',
            status TEXT NOT NULL DEFAULT 'pending',
            created_at INTEGER NOT NULL
        );
    )");

    // Миграция для баз, созданных на предыдущем шаге (игнорируем ошибку, если колонка уже есть)
    sqlite3_exec(db_, "ALTER TABLE outbound_queue ADD COLUMN srs_domain TEXT NOT NULL DEFAULT '';",
                 nullptr, nullptr, nullptr);
}

Storage::~Storage() {
    if (db_) sqlite3_close(db_);
}

void Storage::exec_sql(const char* sql) {
    char* err = nullptr;
    if (sqlite3_exec(db_, sql, nullptr, nullptr, &err) != SQLITE_OK) {
        std::string msg = err ? err : "unknown sqlite error";
        sqlite3_free(err);
        throw std::runtime_error("SQLite error: " + msg);
    }
}

std::optional<std::string> Storage::get_setting(const std::string& key) {
    std::lock_guard lk(db_mtx_);
    sqlite3_stmt* stmt = nullptr;
    const char* sql = "SELECT value FROM settings WHERE key = ?;";
    std::optional<std::string> res;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, key.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            res = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
        }
        sqlite3_finalize(stmt);
    }
    return res;
}

bool Storage::set_setting(const std::string& key, const std::string& value) {
    std::lock_guard lk(db_mtx_);
    sqlite3_stmt* stmt = nullptr;
    const char* sql = R"(
        INSERT INTO settings(key, value) VALUES(?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value;
    )";
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(stmt, 1, key.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, value.c_str(), -1, SQLITE_TRANSIENT);
    bool ok = (sqlite3_step(stmt) == SQLITE_DONE);
    sqlite3_finalize(stmt);
    return ok;
}

std::string Storage::get_or_create_srs_secret() {
    if (auto existing = get_setting("srs_secret")) {
        if (!existing->empty()) return *existing;
    }
    std::string secret = crypto::random_hex(32);
    set_setting("srs_secret", secret);
    return secret;
}

std::vector<Domain> Storage::list_domains() {
    std::lock_guard lk(db_mtx_);
    std::vector<Domain> result;
    sqlite3_stmt* stmt = nullptr;
    const char* sql = "SELECT id, name, enabled FROM domains ORDER BY name;";
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            Domain d;
            d.id = sqlite3_column_int64(stmt, 0);
            d.name = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
            d.enabled = sqlite3_column_int(stmt, 2) != 0;
            result.push_back(std::move(d));
        }
        sqlite3_finalize(stmt);
    }
    return result;
}

bool Storage::add_domain(const std::string& name) {
    std::lock_guard lk(db_mtx_);
    sqlite3_stmt* stmt = nullptr;
    const char* sql = "INSERT INTO domains(name, enabled) VALUES(?, 1);";
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(stmt, 1, name.c_str(), -1, SQLITE_TRANSIENT);
    bool ok = (sqlite3_step(stmt) == SQLITE_DONE);
    sqlite3_finalize(stmt);
    return ok;
}

bool Storage::set_domain_enabled(int64_t id, bool enabled) {
    std::lock_guard lk(db_mtx_);
    sqlite3_stmt* stmt = nullptr;
    const char* sql = "UPDATE domains SET enabled = ? WHERE id = ?;";
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_int(stmt, 1, enabled ? 1 : 0);
    sqlite3_bind_int64(stmt, 2, id);
    bool ok = (sqlite3_step(stmt) == SQLITE_DONE);
    sqlite3_finalize(stmt);
    return ok;
}

bool Storage::delete_domain(int64_t id) {
    std::lock_guard lk(db_mtx_);
    sqlite3_stmt* stmt = nullptr;
    const char* sql = "DELETE FROM domains WHERE id = ?;";
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_int64(stmt, 1, id);
    bool ok = (sqlite3_step(stmt) == SQLITE_DONE);
    sqlite3_finalize(stmt);
    return ok;
}

std::vector<Mailbox> Storage::list_mailboxes() {
    std::lock_guard lk(db_mtx_);
    std::vector<Mailbox> result;
    sqlite3_stmt* stmt = nullptr;
    const char* sql = "SELECT id, address, domain, forward_to, srs_enabled, keep_local_copy, enabled FROM mailboxes ORDER BY address;";
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            Mailbox m;
            m.id = sqlite3_column_int64(stmt, 0);
            m.address = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
            m.domain = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 2));
            m.forward_to = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 3));
            m.srs_enabled = sqlite3_column_int(stmt, 4) != 0;
            m.keep_local_copy = sqlite3_column_int(stmt, 5) != 0;
            m.enabled = sqlite3_column_int(stmt, 6) != 0;
            result.push_back(std::move(m));
        }
        sqlite3_finalize(stmt);
    }
    return result;
}

bool Storage::add_mailbox(const std::string& address,
                          const std::string& password_hash,
                          const std::string& forward_to,
                          bool srs_enabled,
                          bool keep_local_copy) {
    auto at = address.find('@');
    if (at == std::string::npos || at + 1 >= address.size()) return false;
    std::string domain = address.substr(at + 1);

    std::lock_guard lk(db_mtx_);
    sqlite3_stmt* stmt = nullptr;
    const char* sql = R"(
        INSERT INTO mailboxes(address, domain, password_hash, forward_to, srs_enabled, keep_local_copy)
        VALUES(?, ?, ?, ?, ?, ?);
    )";
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(stmt, 1, address.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, domain.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, password_hash.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, forward_to.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 5, srs_enabled ? 1 : 0);
    sqlite3_bind_int(stmt, 6, keep_local_copy ? 1 : 0);
    bool ok = (sqlite3_step(stmt) == SQLITE_DONE);
    sqlite3_finalize(stmt);
    return ok;
}

bool Storage::update_mailbox(int64_t id,
                             const std::string& password_hash,
                             const std::string& forward_to,
                             bool srs_enabled,
                             bool keep_local_copy,
                             bool enabled) {
    std::lock_guard lk(db_mtx_);
    sqlite3_stmt* stmt = nullptr;
    const char* sql = password_hash.empty()
        ? "UPDATE mailboxes SET forward_to = ?, srs_enabled = ?, keep_local_copy = ?, enabled = ? WHERE id = ?;"
        : "UPDATE mailboxes SET forward_to = ?, srs_enabled = ?, keep_local_copy = ?, enabled = ?, password_hash = ? WHERE id = ?;";

    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(stmt, 1, forward_to.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 2, srs_enabled ? 1 : 0);
    sqlite3_bind_int(stmt, 3, keep_local_copy ? 1 : 0);
    sqlite3_bind_int(stmt, 4, enabled ? 1 : 0);
    if (password_hash.empty()) {
        sqlite3_bind_int64(stmt, 5, id);
    } else {
        sqlite3_bind_text(stmt, 5, password_hash.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 6, id);
    }
    bool ok = (sqlite3_step(stmt) == SQLITE_DONE);
    sqlite3_finalize(stmt);
    return ok;
}

bool Storage::delete_mailbox(int64_t id) {
    std::lock_guard lk(db_mtx_);
    sqlite3_stmt* stmt = nullptr;
    const char* sql = "DELETE FROM mailboxes WHERE id = ?;";
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_int64(stmt, 1, id);
    bool ok = (sqlite3_step(stmt) == SQLITE_DONE);
    sqlite3_finalize(stmt);
    return ok;
}

std::optional<Mailbox> Storage::find_mailbox(const std::string& address) {
    std::lock_guard lk(db_mtx_);
    sqlite3_stmt* stmt = nullptr;
    const char* sql = R"(
        SELECT m.id, m.address, m.domain, m.forward_to, m.srs_enabled, m.keep_local_copy, m.enabled
        FROM mailboxes m
        JOIN domains d ON d.name = m.domain
        WHERE lower(m.address) = lower(?) AND m.enabled = 1 AND d.enabled = 1;
    )";
    std::optional<Mailbox> res;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, address.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            Mailbox m;
            m.id = sqlite3_column_int64(stmt, 0);
            m.address = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
            m.domain = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 2));
            m.forward_to = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 3));
            m.srs_enabled = sqlite3_column_int(stmt, 4) != 0;
            m.keep_local_copy = sqlite3_column_int(stmt, 5) != 0;
            m.enabled = sqlite3_column_int(stmt, 6) != 0;
            res = std::move(m);
        }
        sqlite3_finalize(stmt);
    }
    return res;
}

bool Storage::verify_mailbox_credentials(const std::string& address, const std::string& password) {
    if (address.empty() || password.empty()) return false;

    std::string stored_hash;
    {
        std::lock_guard lk(db_mtx_);
        sqlite3_stmt* stmt = nullptr;
        const char* sql = R"(
            SELECT m.password_hash
            FROM mailboxes m
            JOIN domains d ON d.name = m.domain
            WHERE lower(m.address) = lower(?) AND m.enabled = 1 AND d.enabled = 1;
        )";
        if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return false;
        sqlite3_bind_text(stmt, 1, address.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            const auto* txt = sqlite3_column_text(stmt, 0);
            if (txt) stored_hash = reinterpret_cast<const char*>(txt);
        }
        sqlite3_finalize(stmt);
    }

    if (stored_hash.empty()) return false;
    return crypto::verify_password(password, stored_hash);
}

std::filesystem::path Storage::save_eml(const Mailbox& mb,
                                        const std::string& mail_from,
                                        const std::string& raw_data) {
    auto user = mb.address.substr(0, mb.address.find('@'));
    auto box_dir = data_dir_ / "mail" / mb.domain / user / "new";
    std::filesystem::create_directories(box_dir);

    auto ts = std::chrono::duration_cast<std::chrono::milliseconds>(
                  std::chrono::system_clock::now().time_since_epoch()).count();
    auto file_path = box_dir / (std::to_string(ts) + ".eml");

    std::ofstream ofs(file_path, std::ios::binary);
    ofs << "Return-Path: <" << mail_from << ">\r\n"
        << "Delivered-To: " << mb.address << "\r\n"
        << raw_data;
    ofs.close();

    {
        std::lock_guard lk(db_mtx_);
        ++received_count_;
    }
    return file_path;
}

int64_t Storage::enqueue_outbound(const std::string& mail_from,
                                  const std::string& rcpt_to,
                                  const std::string& raw_data,
                                  bool srs_rewrite,
                                  const std::string& srs_domain) {
    auto now_sec = std::chrono::duration_cast<std::chrono::seconds>(
                       std::chrono::system_clock::now().time_since_epoch()).count();
    auto file_name = std::to_string(now_sec) + "_" + crypto::random_hex(6) + ".eml";
    auto file_path = data_dir_ / "queue" / file_name;

    {
        std::ofstream ofs(file_path, std::ios::binary);
        ofs << raw_data;
    }

    std::lock_guard lk(db_mtx_);
    sqlite3_stmt* stmt = nullptr;
    const char* sql = R"(
        INSERT INTO outbound_queue(mail_from, rcpt_to, eml_path, srs_rewrite, srs_domain, next_attempt, created_at)
        VALUES(?, ?, ?, ?, ?, ?, ?);
    )";
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return -1;
    auto path_str = file_path.string();
    sqlite3_bind_text(stmt, 1, mail_from.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, rcpt_to.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, path_str.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 4, srs_rewrite ? 1 : 0);
    sqlite3_bind_text(stmt, 5, srs_domain.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 6, now_sec);
    sqlite3_bind_int64(stmt, 7, now_sec);

    int64_t id = -1;
    if (sqlite3_step(stmt) == SQLITE_DONE) {
        id = sqlite3_last_insert_rowid(db_);
    }
    sqlite3_finalize(stmt);
    return id;
}

QueueItem Storage::read_queue_row(sqlite3_stmt* stmt) {
    auto col_str = [&](int idx) -> std::string {
        const auto* txt = sqlite3_column_text(stmt, idx);
        return txt ? reinterpret_cast<const char*>(txt) : "";
    };
    QueueItem q;
    q.id = sqlite3_column_int64(stmt, 0);
    q.mail_from = col_str(1);
    q.rcpt_to = col_str(2);
    q.eml_path = col_str(3);
    q.srs_rewrite = sqlite3_column_int(stmt, 4) != 0;
    q.srs_domain = col_str(5);
    q.attempts = sqlite3_column_int(stmt, 6);
    q.next_attempt = sqlite3_column_int64(stmt, 7);
    q.last_error = col_str(8);
    q.status = col_str(9);
    q.created_at = sqlite3_column_int64(stmt, 10);
    return q;
}

std::vector<QueueItem> Storage::fetch_due_queue_items(int limit) {
    auto now_sec = std::chrono::duration_cast<std::chrono::seconds>(
                       std::chrono::system_clock::now().time_since_epoch()).count();
    std::lock_guard lk(db_mtx_);
    std::vector<QueueItem> out;
    sqlite3_stmt* stmt = nullptr;
    const char* sql = R"(
        SELECT id, mail_from, rcpt_to, eml_path, srs_rewrite, srs_domain,
               attempts, next_attempt, last_error, status, created_at
        FROM outbound_queue
        WHERE status = 'pending' AND next_attempt <= ?
        ORDER BY next_attempt ASC, id ASC
        LIMIT ?;
    )";
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, now_sec);
        sqlite3_bind_int(stmt, 2, limit);
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            out.push_back(read_queue_row(stmt));
        }
        sqlite3_finalize(stmt);
    }
    return out;
}

std::vector<QueueItem> Storage::list_queue_items(int limit) {
    std::lock_guard lk(db_mtx_);
    std::vector<QueueItem> out;
    sqlite3_stmt* stmt = nullptr;
    const char* sql = R"(
        SELECT id, mail_from, rcpt_to, eml_path, srs_rewrite, srs_domain,
               attempts, next_attempt, last_error, status, created_at
        FROM outbound_queue
        ORDER BY id DESC
        LIMIT ?;
    )";
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_int(stmt, 1, limit);
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            out.push_back(read_queue_row(stmt));
        }
        sqlite3_finalize(stmt);
    }
    return out;
}

void Storage::mark_queue_sent(int64_t id, const std::string& eml_path) {
    {
        std::lock_guard lk(db_mtx_);
        sqlite3_stmt* stmt = nullptr;
        const char* sql = "UPDATE outbound_queue SET status = 'sent', last_error = '' WHERE id = ?;";
        if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
            sqlite3_bind_int64(stmt, 1, id);
            sqlite3_step(stmt);
            sqlite3_finalize(stmt);
        }
        ++sent_count_;
    }
    std::error_code ec;
    if (!eml_path.empty()) std::filesystem::remove(eml_path, ec);
}

void Storage::mark_queue_retry(int64_t id,
                               int new_attempts,
                               int64_t next_attempt_epoch,
                               const std::string& err,
                               bool permanent_fail) {
    std::lock_guard lk(db_mtx_);
    sqlite3_stmt* stmt = nullptr;
    const char* sql = R"(
        UPDATE outbound_queue
        SET attempts = ?, next_attempt = ?, last_error = ?, status = ?
        WHERE id = ?;
    )";
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        std::string st = (permanent_fail || new_attempts >= 8) ? "failed" : "pending";
        sqlite3_bind_int(stmt, 1, new_attempts);
        sqlite3_bind_int64(stmt, 2, next_attempt_epoch);
        sqlite3_bind_text(stmt, 3, err.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 4, st.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 5, id);
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);
    }
}

bool Storage::retry_queue_now(int64_t id) {
    auto now_sec = std::chrono::duration_cast<std::chrono::seconds>(
                       std::chrono::system_clock::now().time_since_epoch()).count();
    std::lock_guard lk(db_mtx_);
    sqlite3_stmt* stmt = nullptr;
    const char* sql = "UPDATE outbound_queue SET status = 'pending', next_attempt = ? WHERE id = ?;";
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_int64(stmt, 1, now_sec);
    sqlite3_bind_int64(stmt, 2, id);
    bool ok = (sqlite3_step(stmt) == SQLITE_DONE);
    sqlite3_finalize(stmt);
    return ok;
}

bool Storage::delete_queue_item(int64_t id) {
    std::string eml_path;
    {
        std::lock_guard lk(db_mtx_);
        sqlite3_stmt* sel = nullptr;
        if (sqlite3_prepare_v2(db_, "SELECT eml_path FROM outbound_queue WHERE id = ?;", -1, &sel, nullptr) == SQLITE_OK) {
            sqlite3_bind_int64(sel, 1, id);
            if (sqlite3_step(sel) == SQLITE_ROW) {
                const auto* txt = sqlite3_column_text(sel, 0);
                if (txt) eml_path = reinterpret_cast<const char*>(txt);
            }
            sqlite3_finalize(sel);
        }

        sqlite3_stmt* del = nullptr;
        if (sqlite3_prepare_v2(db_, "DELETE FROM outbound_queue WHERE id = ?;", -1, &del, nullptr) != SQLITE_OK) return false;
        sqlite3_bind_int64(del, 1, id);
        bool ok = (sqlite3_step(del) == SQLITE_DONE);
        sqlite3_finalize(del);
        if (!ok) return false;
    }
    std::error_code ec;
    if (!eml_path.empty()) std::filesystem::remove(eml_path, ec);
    return true;
}

void Storage::log(const std::string& tag, const std::string& level, const std::string& msg) {
    LogEntry entry;
    {
        std::lock_guard lk(log_mtx_);
        entry.seq = ++log_seq_;
        entry.timestamp = current_time_str();
        entry.tag = tag;
        entry.level = level;
        entry.message = msg;
        logs_.push_back(entry);
        if (logs_.size() > 500) logs_.pop_front();
    }
    log_cv_.notify_all();
    std::cout << "[" << entry.timestamp << "] [" << tag << "] " << msg << "\n";
}

std::vector<LogEntry> Storage::get_logs_since(uint64_t last_seq,
                                              int timeout_ms,
                                              const std::atomic<bool>& stopping) {
    std::unique_lock lk(log_mtx_);
    log_cv_.wait_for(lk, std::chrono::milliseconds(timeout_ms), [&] {
        return stopping.load() || (!logs_.empty() && logs_.back().seq > last_seq);
    });

    std::vector<LogEntry> out;
    for (const auto& e : logs_) {
        if (e.seq > last_seq) out.push_back(e);
    }
    return out;
}

void Storage::notify_shutdown() {
    log_cv_.notify_all();
}

uint64_t Storage::received_count() const {
    std::lock_guard lk(db_mtx_);
    return received_count_;
}

uint64_t Storage::sent_count() const {
    std::lock_guard lk(db_mtx_);
    return sent_count_;
}

std::string Storage::current_time_str() {
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm_buf{};
#ifdef _WIN32
    localtime_s(&tm_buf, &t);
#else
    localtime_r(&t, &tm_buf);
#endif
    std::ostringstream oss;
    oss << std::put_time(&tm_buf, "%H:%M:%S");
    return oss.str();
}

} // namespace minimail