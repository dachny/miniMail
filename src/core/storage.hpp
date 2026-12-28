#pragma once

#include <sqlite3.h>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace minimail {

struct Domain {
    int64_t id = 0;
    std::string name;
    bool enabled = true;
};

struct Mailbox {
    int64_t id = 0;
    std::string address;
    std::string domain;
    std::string forward_to;
    bool srs_enabled = true;
    bool keep_local_copy = true;
    bool enabled = true;
};

struct QueueItem {
    int64_t id = 0;
    std::string mail_from;
    std::string rcpt_to;
    std::string eml_path;
    bool srs_rewrite = false;
    std::string srs_domain;
    int attempts = 0;
    int64_t next_attempt = 0;
    std::string last_error;
    std::string status; // pending, sent, failed
    int64_t created_at = 0;
};

struct LogEntry {
    uint64_t seq = 0;
    std::string timestamp;
    std::string tag;    // SMTP-IN, SMTP-SUB, SMTP-OUT, WEB, CORE
    std::string level;  // info, ok, warn, err
    std::string message;
};

class Storage {
public:
    explicit Storage(const std::filesystem::path& data_dir);
    ~Storage();

    Storage(const Storage&) = delete;
    Storage& operator=(const Storage&) = delete;

    const std::filesystem::path& data_dir() const { return data_dir_; }

    // Настройки (учетка админа, SRS-секрет)
    std::optional<std::string> get_setting(const std::string& key);
    bool set_setting(const std::string& key, const std::string& value);
    std::string get_or_create_srs_secret();

    // Домены
    std::vector<Domain> list_domains();
    bool add_domain(const std::string& name);
    bool set_domain_enabled(int64_t id, bool enabled);
    bool delete_domain(int64_t id);

    // Почтовые ящики
    std::vector<Mailbox> list_mailboxes();
    bool add_mailbox(const std::string& address,
                     const std::string& password_hash,
                     const std::string& forward_to,
                     bool srs_enabled,
                     bool keep_local_copy);
    bool update_mailbox(int64_t id,
                        const std::string& password_hash,
                        const std::string& forward_to,
                        bool srs_enabled,
                        bool keep_local_copy,
                        bool enabled);
    bool delete_mailbox(int64_t id);
    std::optional<Mailbox> find_mailbox(const std::string& address);
    bool verify_mailbox_credentials(const std::string& address, const std::string& password);

    // Входящая почта (Maildir)
    std::filesystem::path save_eml(const Mailbox& mb,
                                   const std::string& mail_from,
                                   const std::string& raw_data);

    // Исходящая очередь
    int64_t enqueue_outbound(const std::string& mail_from,
                             const std::string& rcpt_to,
                             const std::string& raw_data,
                             bool srs_rewrite,
                             const std::string& srs_domain = "");
    std::vector<QueueItem> fetch_due_queue_items(int limit = 10);
    std::vector<QueueItem> list_queue_items(int limit = 100);
    void mark_queue_sent(int64_t id, const std::string& eml_path);
    void mark_queue_retry(int64_t id, int new_attempts, int64_t next_attempt_epoch, const std::string& err, bool permanent_fail);
    bool retry_queue_now(int64_t id);
    bool delete_queue_item(int64_t id);

    // Потоковые логи для SSE
    void log(const std::string& tag, const std::string& level, const std::string& msg);
    std::vector<LogEntry> get_logs_since(uint64_t last_seq,
                                         int timeout_ms,
                                         const std::atomic<bool>& stopping);
    void notify_shutdown();

    uint64_t received_count() const;
    uint64_t sent_count() const;

private:
    void exec_sql(const char* sql);
    static QueueItem read_queue_row(sqlite3_stmt* stmt);
    static std::string current_time_str();

    std::filesystem::path data_dir_;
    sqlite3* db_ = nullptr;
    mutable std::mutex db_mtx_;

    std::mutex log_mtx_;
    std::condition_variable log_cv_;
    std::deque<LogEntry> logs_;
    uint64_t log_seq_ = 0;
    uint64_t received_count_ = 0;
    uint64_t sent_count_ = 0;
};

} // namespace minimail