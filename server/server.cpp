#include <net.h>
#include <protocol.h>
#include <sha256.h>
#include <bigint.h>

#include <soci/soci.h>
#include <soci/sqlite3/soci-sqlite3.h>

#include <atomic>
#include <chrono>
#include <csignal>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <future>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <optional>
#include <random>
#include <shared_mutex>
#include <sstream>
#include <thread>
#include <unordered_map>

namespace fs = std::filesystem;
using Bytes = std::vector<std::uint8_t>;

std::mutex log_mutex;
template <class... Args>
void log(Args&&... args) {
    std::lock_guard lock(log_mutex);
    const auto t = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    std::tm tm{}; localtime_r(&t, &tm);
    std::cout << std::put_time(&tm, "[%H:%M:%S] ");
    (std::cout << ... << args) << std::endl;
}

class TokenTable {
    std::unordered_map<std::string, std::string> table_;
    mutable std::shared_mutex mutex_;
public:
    std::string issue(const std::string& login) {
        static const char* alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        thread_local std::mt19937_64 gen(std::random_device{}());
        std::uniform_int_distribution<int> dist(0, 61);
        std::unique_lock lock(mutex_);
        std::string token;
        do {
            token.clear();
            for (std::size_t i = 0; i < Protocol::TOKEN_LEN; i++) token.push_back(alphabet[dist(gen)]);
        } while (table_.count(token));
        table_[token] = login;
        return token;
    }
    std::optional<std::string> find(const std::string& token) const {
        std::shared_lock lock(mutex_);
        auto it = table_.find(token);
        if (it == table_.end()) return std::nullopt;
        return it->second;
    }
    bool erase(const std::string& token) {
        std::unique_lock lock(mutex_);
        return table_.erase(token) > 0;
    }
};

struct FileRecord {
    std::string file_name, server_name, cipher, iv_hex, key_dec;
    std::uint64_t size = 0;
};

class Storage {
    soci::session sql_;
    std::mutex mutex_;
    fs::path root_;

    static std::string table(const std::string& login) { return "\"" + login + "\""; }

    static std::string hex(const Bytes& b) { return Hash::to_hex(b); }
    static Bytes unhex(const std::string& s) {
        Bytes out;
        for (std::size_t i = 0; i + 1 < s.size(); i += 2) out.push_back(static_cast<std::uint8_t>(std::stoi(s.substr(i, 2), nullptr, 16)));
        return out;
    }

public:
    explicit Storage(const fs::path& root) : root_(fs::absolute(root)) {
        fs::create_directories(root_);
        sql_.open(soci::sqlite3, "db=" + (root_ / "fileshare.db").string());
        sql_ << "CREATE TABLE IF NOT EXISTS _users_ ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "login TEXT NOT NULL UNIQUE COLLATE NOCASE, "
                "password TEXT NOT NULL)";
    }

    const fs::path& root() const { return root_; }

    bool add_user(const std::string& login, const std::string& password) {
        const auto record = Hash::make_password_record(password);
        std::lock_guard lock(mutex_);
        int count = 0;
        sql_ << "SELECT COUNT(*) FROM _users_ WHERE login = :l", soci::use(login), soci::into(count);
        if (count > 0) return false;
        soci::transaction tr(sql_);
        sql_ << "INSERT INTO _users_(login, password) VALUES(:l, :p)", soci::use(login), soci::use(record);
        sql_ << "CREATE TABLE IF NOT EXISTS " << table(login) << " ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "file_name TEXT NOT NULL UNIQUE, "
                "server_name TEXT NOT NULL, "
                "size INTEGER NOT NULL, "
                "cipher TEXT NOT NULL, "
                "iv TEXT NOT NULL, "
                "key TEXT NOT NULL)";
        tr.commit();
        fs::create_directories(root_ / login);
        return true;
    }

    std::optional<std::pair<std::string, std::string>> find_user(const std::string& login) {
        std::lock_guard lock(mutex_);
        std::string canonical, record;
        soci::indicator ind;
        sql_ << "SELECT login, password FROM _users_ WHERE login = :l", soci::use(login), soci::into(canonical, ind), soci::into(record);
        if (!sql_.got_data()) return std::nullopt;
        return std::make_pair(canonical, record);
    }

    std::size_t file_count(const std::string& login) {
        std::lock_guard lock(mutex_);
        int count = 0;
        sql_ << "SELECT COUNT(*) FROM " << table(login), soci::into(count);
        return static_cast<std::size_t>(count);
    }

    std::optional<FileRecord> find_file(const std::string& login, const std::string& name) {
        std::lock_guard lock(mutex_);
        FileRecord r;
        long long size = 0;
        sql_ << "SELECT file_name, server_name, size, cipher, iv, key FROM " << table(login) << " WHERE file_name = :n",
            soci::use(name), soci::into(r.file_name), soci::into(r.server_name), soci::into(size),
            soci::into(r.cipher), soci::into(r.iv_hex), soci::into(r.key_dec);
        if (!sql_.got_data()) return std::nullopt;
        r.size = static_cast<std::uint64_t>(size);
        return r;
    }

    std::vector<FileRecord> list_files(const std::string& login) {
        std::lock_guard lock(mutex_);
        std::vector<FileRecord> out;
        soci::rowset<soci::row> rows = (sql_.prepare << "SELECT file_name, server_name, size FROM " << table(login) << " ORDER BY id");
        for (const auto& row : rows) {
            FileRecord r;
            r.file_name = row.get<std::string>(0);
            r.server_name = row.get<std::string>(1);
            switch (row.get_properties(2).get_data_type()) {
                case soci::dt_integer:   r.size = static_cast<std::uint64_t>(row.get<int>(2)); break;
                case soci::dt_long_long: r.size = static_cast<std::uint64_t>(row.get<long long>(2)); break;
                default:                 r.size = std::stoull(row.get<std::string>(2)); break;
            }
            out.push_back(std::move(r));
        }
        return out;
    }

    fs::path file_path(const std::string& login, const std::string& server_name) const { return root_ / login / server_name; }

    enum class AddResult { OK, EXISTS, LIMIT };

    AddResult add_file(const std::string& login, const std::string& name, const Bytes& data,
                       const std::string& cipher, const Bytes& iv, const Bytes& key) {
        thread_local std::mt19937_64 gen(std::random_device{}());
        std::ostringstream sn;
        sn << std::hex << std::setfill('0') << std::setw(16) << gen() << std::setw(16) << gen() << ".bin";
        const auto server_name = sn.str();
        const auto path = file_path(login, server_name);
        fs::create_directories(path.parent_path());
        {
            std::ofstream out(path, std::ios::binary);
            if (!out) throw std::runtime_error("не удалось создать файл " + path.string());
            out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
            if (!out) throw std::runtime_error("ошибка записи " + path.string());
        }
        try {
            std::lock_guard lock(mutex_);
            int same = 0, total = 0;
            sql_ << "SELECT COUNT(*) FROM " << table(login) << " WHERE file_name = :n", soci::use(name), soci::into(same);
            sql_ << "SELECT COUNT(*) FROM " << table(login), soci::into(total);
            if (same > 0 || static_cast<std::size_t>(total) >= Protocol::MAX_FILES_PER_USER) {
                fs::remove(path);
                return same > 0 ? AddResult::EXISTS : AddResult::LIMIT;
            }
            const long long size = static_cast<long long>(data.size());
            const auto iv_hex = hex(iv);
            const auto key_dec = BigInt::bytes_to_decimal(key);
            sql_ << "INSERT INTO " << table(login) << "(file_name, server_name, size, cipher, iv, key) "
                    "VALUES(:n, :s, :z, :c, :i, :k)",
                soci::use(name), soci::use(server_name), soci::use(size), soci::use(cipher), soci::use(iv_hex), soci::use(key_dec);
        } catch (...) {
            fs::remove(path);
            throw;
        }
        return AddResult::OK;
    }

    Bytes read_data(const std::string& login, const FileRecord& r) const {
        std::ifstream in(file_path(login, r.server_name), std::ios::binary);
        if (!in) throw std::runtime_error("файл данных отсутствует на диске");
        return Bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    }

    bool remove_file(const std::string& login, const std::string& name) {
        std::string server_name;
        {
            std::lock_guard lock(mutex_);
            sql_ << "SELECT server_name FROM " << table(login) << " WHERE file_name = :n", soci::use(name), soci::into(server_name);
            if (!sql_.got_data()) return false;
            sql_ << "DELETE FROM " << table(login) << " WHERE file_name = :n", soci::use(name);
        }
        std::error_code ec;
        fs::remove(file_path(login, server_name), ec);
        return true;
    }

    static Bytes iv_bytes(const FileRecord& r) { return unhex(r.iv_hex); }
    static Bytes key_bytes(const FileRecord& r) { return BigInt::decimal_to_bytes(r.key_dec, Protocol::key_bytes(r.cipher)); }
};

class Server {
    Storage storage_;
    TokenTable tokens_;
    std::atomic<int> active_{0};

    static Bytes response(std::uint8_t code, std::uint8_t err, std::uint8_t b3 = 0, std::uint8_t b4 = 0) {
        return Bytes{code, err, b3, b4};
    }

    void on_register(int fd, const std::uint8_t h[4]) {
        const auto login = Net::recv_string(fd, h[1]);
        const auto password = Net::recv_string(fd, h[2]);
        std::uint8_t err = Protocol::Register::UNKNOWN;
        try {
            if (!Protocol::valid_login(login) || !Protocol::valid_password(password)) err = Protocol::BAD_REQUEST;
            else err = storage_.add_user(login, password) ? Protocol::Register::OK : Protocol::Register::USER_EXISTS;
        } catch (const std::exception& e) { log("register error: ", e.what()); }
        log("REGISTER '", login, "' -> ", int(err));
        Net::send_all(fd, response(Protocol::REGISTER, err));
    }

    void on_login(int fd, const std::uint8_t h[4]) {
        const auto login = Net::recv_string(fd, h[1]);
        const auto password = Net::recv_string(fd, h[2]);
        std::uint8_t err = Protocol::Login::UNKNOWN;
        std::string token;
        try {
            auto user = Protocol::valid_login(login) ? storage_.find_user(login) : std::nullopt;
            if (!user) err = Protocol::Login::NO_SUCH_LOGIN;
            else if (!Hash::check_password(password, user->second)) err = Protocol::Login::WRONG_PASSWORD;
            else { token = tokens_.issue(user->first); err = Protocol::Login::OK; }
        } catch (const std::exception& e) { log("login error: ", e.what()); }
        log("LOGIN '", login, "' -> ", int(err));
        auto out = response(Protocol::LOGIN, err, static_cast<std::uint8_t>(token.size()));
        Net::append(out, token);
        Net::send_all(fd, out);
    }

    void on_put(int fd, const std::uint8_t h[4]) {
        const auto token = Net::recv_string(fd, h[1]);
        const auto name = Net::recv_string(fd, h[2]);
        if (h[3] > 3) { Net::send_all(fd, response(Protocol::PUT_FILE, Protocol::BAD_REQUEST)); throw Net::NetError("bad length field"); }
        const auto len = Net::recv_uint(fd, std::size_t{1} << h[3]);
        if (len > Protocol::MAX_FILE_SIZE) { Net::send_all(fd, response(Protocol::PUT_FILE, Protocol::BAD_REQUEST)); throw Net::NetError("file too large"); }
        const auto desc = Net::recv_string(fd, Protocol::CIPHER_DESC_LEN);
        if (!Protocol::valid_cipher_desc(desc)) { Net::send_all(fd, response(Protocol::PUT_FILE, Protocol::BAD_REQUEST)); throw Net::NetError("bad cipher"); }
        const auto data = Net::recv_bytes(fd, static_cast<std::size_t>(len));
        const auto iv = Net::recv_bytes(fd, Protocol::IV_LEN);
        const auto key = Net::recv_bytes(fd, Protocol::key_bytes(desc));

        std::uint8_t err = Protocol::Put::UNKNOWN;
        std::string login;
        try {
            auto user = tokens_.find(token);
            if (!user) err = Protocol::BAD_TOKEN;
            else if (!Protocol::valid_filename(name)) err = Protocol::BAD_REQUEST;
            else {
                login = *user;
                switch (storage_.add_file(login, name, data, desc, iv, key)) {
                    case Storage::AddResult::OK:     err = Protocol::Put::OK; break;
                    case Storage::AddResult::EXISTS: err = Protocol::Put::FILE_EXISTS; break;
                    case Storage::AddResult::LIMIT:  err = Protocol::Put::LIMIT_REACHED; break;
                }
            }
        } catch (const std::exception& e) { log("put error: ", e.what()); }
        log("PUT '", login, "/", name, "' (", len, " B, ", desc, ") -> ", int(err));
        Net::send_all(fd, response(Protocol::PUT_FILE, err));
    }

    void on_get(int fd, const std::uint8_t h[4], bool remove_after) {
        const std::uint8_t code = remove_after ? Protocol::TAKE_FILE : Protocol::GET_FILE;
        const auto token = Net::recv_string(fd, h[1]);
        const auto name = Net::recv_string(fd, h[2]);
        std::uint8_t err = Protocol::Get::UNKNOWN;
        std::string login;
        Bytes payload;
        try {
            auto user = tokens_.find(token);
            if (!user) err = Protocol::BAD_TOKEN;
            else {
                login = *user;
                auto rec = storage_.find_file(login, name);
                if (!rec) err = Protocol::Get::NO_SUCH_FILE;
                else {
                    const auto data = storage_.read_data(login, *rec);
                    const auto p = Protocol::length_field_power(data.size());
                    Net::append(payload, rec->cipher);
                    payload.push_back(p);
                    Net::put_uint(payload, data.size(), std::size_t{1} << p);
                    Net::append(payload, data);
                    Net::append(payload, Storage::iv_bytes(*rec));
                    Net::append(payload, Storage::key_bytes(*rec));
                    err = Protocol::Get::OK;
                }
            }
        } catch (const std::exception& e) { log("get error: ", e.what()); payload.clear(); err = Protocol::Get::UNKNOWN; }

        auto out = response(code, err);
        Net::append(out, payload);
        Net::send_all(fd, out);
        if (err == Protocol::Get::OK && remove_after) {
            try { storage_.remove_file(login, name); } catch (const std::exception& e) { log("take/remove error: ", e.what()); }
        }
        log(remove_after ? "TAKE '" : "GET '", login, "/", name, "' -> ", int(err));
    }

    void on_delete(int fd, const std::uint8_t h[4]) {
        const auto token = Net::recv_string(fd, h[1]);
        const auto name = Net::recv_string(fd, h[2]);
        std::uint8_t err = Protocol::Get::UNKNOWN;
        std::string login;
        try {
            auto user = tokens_.find(token);
            if (!user) err = Protocol::BAD_TOKEN;
            else { login = *user; err = storage_.remove_file(login, name) ? Protocol::Get::OK : Protocol::Get::NO_SUCH_FILE; }
        } catch (const std::exception& e) { log("delete error: ", e.what()); }
        log("DELETE '", login, "/", name, "' -> ", int(err));
        Net::send_all(fd, response(Protocol::DELETE_FILE, err));
    }

    void on_list(int fd, const std::uint8_t h[4]) {
        const auto token = Net::recv_string(fd, h[1]);
        std::uint8_t err = Protocol::List::UNKNOWN;
        std::string login;
        Bytes body;
        std::size_t count = 0;
        try {
            auto user = tokens_.find(token);
            if (!user) err = Protocol::BAD_TOKEN;
            else {
                login = *user;
                for (const auto& f : storage_.list_files(login)) {
                    const std::string path = "/" + login + "/" + f.server_name;
                    body.push_back(static_cast<std::uint8_t>(f.file_name.size()));
                    Net::append(body, f.file_name);
                    Net::put_uint(body, f.size, 8);
                    body.push_back(static_cast<std::uint8_t>(path.size()));
                    Net::append(body, path);
                    ++count;
                }
                err = Protocol::List::OK;
            }
        } catch (const std::exception& e) { log("list error: ", e.what()); body.clear(); count = 0; }
        auto out = response(Protocol::LIST_FILES, err, static_cast<std::uint8_t>(count >> 8), static_cast<std::uint8_t>(count & 0xFF));
        Net::append(out, body);
        Net::send_all(fd, out);
        log("LIST '", login, "' -> ", int(err), ", files: ", count);
    }

    void on_logout(int fd, const std::uint8_t h[4]) {
        const auto token = Net::recv_string(fd, h[1]);
        const auto user = tokens_.find(token);
        const std::uint8_t err = tokens_.erase(token) ? Protocol::Logout::OK : Protocol::BAD_TOKEN;
        log("LOGOUT '", user ? *user : std::string("?"), "' -> ", int(err));
        Net::send_all(fd, response(Protocol::LOGOUT, err));
    }

public:
    explicit Server(const fs::path& root) : storage_(root) {}

    const fs::path& root() const { return storage_.root(); }

    void serve(Net::Socket sock, std::string peer) {
        ++active_;
        Net::set_timeout(sock.fd(), 60);
        try {
            for (;;) {
                std::uint8_t h[4];
                try { Net::recv_all(sock.fd(), h, 4); } catch (const Net::NetError&) { break; }
                switch (h[0]) {
                    case Protocol::REGISTER:    on_register(sock.fd(), h); break;
                    case Protocol::LOGIN:       on_login(sock.fd(), h); break;
                    case Protocol::PUT_FILE:    on_put(sock.fd(), h); break;
                    case Protocol::GET_FILE:    on_get(sock.fd(), h, false); break;
                    case Protocol::TAKE_FILE:   on_get(sock.fd(), h, true); break;
                    case Protocol::DELETE_FILE: on_delete(sock.fd(), h); break;
                    case Protocol::LIST_FILES:  on_list(sock.fd(), h); break;
                    case Protocol::LOGOUT:      on_logout(sock.fd(), h); break;
                    default:
                        Net::send_all(sock.fd(), response(h[0], Protocol::BAD_REQUEST));
                        throw Net::NetError("неизвестный код запроса " + std::to_string(h[0]));
                }
            }
        } catch (const std::exception& e) {
            log("соединение ", peer, " прервано: ", e.what());
        }
        --active_;
    }
};

std::atomic<bool> stop_flag{false};
int listen_fd = -1;
extern "C" void on_signal(int) { stop_flag = true; if (listen_fd >= 0) ::shutdown(listen_fd, SHUT_RDWR); }

int main(int argc, char** argv) {
    const std::string port = argc > 1 ? argv[1] : "5050";
    const fs::path root = argc > 2 ? argv[2] : "storage";
    std::signal(SIGPIPE, SIG_IGN);
    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    try {
        Server server(root);
        Net::Socket listener = Net::listen_on(port);
        listen_fd = listener.fd();
        log("Сервер запущен на порту ", port, ", каталог данных: ", server.root().string());

        std::vector<std::future<void>> sessions;
        while (!stop_flag) {
            sockaddr_storage addr{};
            socklen_t len = sizeof addr;
            int fd = ::accept(listener.fd(), reinterpret_cast<sockaddr*>(&addr), &len);
            if (fd < 0) { if (errno == EINTR) continue; break; }
            char host[NI_MAXHOST] = "?", serv[NI_MAXSERV] = "?";
            getnameinfo(reinterpret_cast<sockaddr*>(&addr), len, host, sizeof host, serv, sizeof serv, NI_NUMERICHOST | NI_NUMERICSERV);
            std::string peer = std::string(host) + ":" + serv;
            sessions.push_back(std::async(std::launch::async, &Server::serve, &server, Net::Socket(fd), peer));
            std::erase_if(sessions, [](std::future<void>& f) {
                return f.wait_for(std::chrono::seconds(0)) == std::future_status::ready;
            });
        }
        log("Остановка сервера, ожидание активных соединений...");
        for (auto& f : sessions) f.wait();
    } catch (const std::exception& e) {
        std::cerr << "Критическая ошибка: " << e.what() << std::endl;
        return 1;
    }
    return 0;
}
