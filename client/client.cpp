#include <net.h>
#include <protocol.h>
#include <cipher_suite.h>

#include <chrono>
#include <csignal>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <iostream>
#include <optional>
#include <string>
#include <termios.h>
#include <unistd.h>

namespace fs = std::filesystem;
using Bytes = std::vector<std::uint8_t>;

struct InputClosed {};

std::string read_line(const std::string& prompt) {
    std::cout << prompt << std::flush;
    std::string s;
    if (!std::getline(std::cin, s)) throw InputClosed{};
    while (!s.empty() && (s.back() == '\r' || s.back() == ' ')) s.pop_back();
    while (!s.empty() && s.front() == ' ') s.erase(s.begin());
    return s;
}

std::string read_password(const std::string& prompt) {
    const bool tty = isatty(STDIN_FILENO);
    termios old{};
    if (tty) {
        tcgetattr(STDIN_FILENO, &old);
        termios no_echo = old;
        no_echo.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        tcsetattr(STDIN_FILENO, TCSANOW, &no_echo);
    }
    std::string s;
    std::cout << prompt << std::flush;
    const bool ok = static_cast<bool>(std::getline(std::cin, s));
    if (tty) { tcsetattr(STDIN_FILENO, TCSANOW, &old); std::cout << "\n"; }
    if (!ok) throw InputClosed{};
    if (!s.empty() && s.back() == '\r') s.pop_back();
    return s;
}

bool confirm(const std::string& question) {
    for (;;) {
        auto a = read_line(question + " [д/н]: ");
        if (a == "д" || a == "Д" || a == "y" || a == "Y" || a == "да") return true;
        if (a == "н" || a == "Н" || a == "n" || a == "N" || a == "нет") return false;
        std::cout << "Введите «д» или «н».\n";
    }
}

std::string human_size(std::uint64_t n) {
    const char* units[] = {"Б", "КиБ", "МиБ", "ГиБ"};
    double v = static_cast<double>(n);
    int u = 0;
    while (v >= 1024 && u < 3) { v /= 1024; ++u; }
    char buf[64];
    if (u == 0) std::snprintf(buf, sizeof buf, "%llu %s", static_cast<unsigned long long>(n), units[u]);
    else std::snprintf(buf, sizeof buf, "%.1f %s", v, units[u]);
    return buf;
}

template <class F>
auto with_spinner(const std::string& what, F&& f) -> decltype(f()) {
    auto fut = std::async(std::launch::async, std::forward<F>(f));
    const char frames[] = {'|', '/', '-', '\\'};
    std::size_t i = 0;
    const bool tty = isatty(STDOUT_FILENO);
    while (fut.wait_for(std::chrono::milliseconds(120)) != std::future_status::ready) {
        if (tty) std::cout << "\r" << what << " " << frames[i++ % 4] << std::flush;
    }
    if (tty) std::cout << "\r" << std::string(what.size() + 4, ' ') << "\r" << std::flush;
    return fut.get();
}

struct ServerError : std::runtime_error { using std::runtime_error::runtime_error; };

class Connection {
    std::string host_, port_;

    Net::Socket open() const {
        auto s = Net::connect_to(host_, port_);
        Net::set_timeout(s.fd(), 60);
        return s;
    }

    static Bytes header(std::uint8_t code, std::size_t b2, std::size_t b3 = 0, std::size_t b4 = 0) {
        return Bytes{code, static_cast<std::uint8_t>(b2), static_cast<std::uint8_t>(b3), static_cast<std::uint8_t>(b4)};
    }

    static std::array<std::uint8_t, 4> read_header(int fd, std::uint8_t expected) {
        std::array<std::uint8_t, 4> h{};
        Net::recv_all(fd, h.data(), 4);
        if (h[0] != expected) throw ServerError("сервер прислал ответ на другой запрос");
        return h;
    }

public:
    Connection(std::string host, std::string port) : host_(std::move(host)), port_(std::move(port)) {}
    const std::string& host() const { return host_; }
    const std::string& port() const { return port_; }

    void ping() const { open(); }

    std::uint8_t register_user(const std::string& login, const std::string& password) const {
        auto s = open();
        auto req = header(Protocol::REGISTER, login.size(), password.size());
        Net::append(req, login); Net::append(req, password);
        Net::send_all(s.fd(), req);
        return read_header(s.fd(), Protocol::REGISTER)[1];
    }

    std::pair<std::uint8_t, std::string> login(const std::string& login, const std::string& password) const {
        auto s = open();
        auto req = header(Protocol::LOGIN, login.size(), password.size());
        Net::append(req, login); Net::append(req, password);
        Net::send_all(s.fd(), req);
        auto h = read_header(s.fd(), Protocol::LOGIN);
        std::string token = h[1] == Protocol::Login::OK ? Net::recv_string(s.fd(), h[2]) : "";
        return {h[1], token};
    }

    std::uint8_t put_file(const std::string& token, const std::string& name, const CipherSuite::Params& p, const Bytes& data) const {
        auto s = open();
        const auto power = Protocol::length_field_power(data.size());
        auto req = header(Protocol::PUT_FILE, token.size(), name.size(), power);
        Net::append(req, token);
        Net::append(req, name);
        Net::put_uint(req, data.size(), std::size_t{1} << power);
        Net::append(req, p.desc);
        Net::append(req, data);
        Net::append(req, p.iv);
        Net::append(req, p.key);
        Net::send_all(s.fd(), req);
        return read_header(s.fd(), Protocol::PUT_FILE)[1];
    }

    struct Download { std::uint8_t err = 0; CipherSuite::Params params; Bytes data; };

    Download get_file(const std::string& token, const std::string& name, bool remove) const {
        const std::uint8_t code = remove ? Protocol::TAKE_FILE : Protocol::GET_FILE;
        auto s = open();
        auto req = header(code, token.size(), name.size());
        Net::append(req, token); Net::append(req, name);
        Net::send_all(s.fd(), req);
        Download d;
        auto h = read_header(s.fd(), code);
        d.err = h[1];
        if (d.err != Protocol::Get::OK) return d;
        d.params.desc = Net::recv_string(s.fd(), Protocol::CIPHER_DESC_LEN);
        if (!Protocol::valid_cipher_desc(d.params.desc)) throw ServerError("неизвестный шифр в ответе сервера");
        const auto power = Net::recv_uint(s.fd(), 1);
        if (power > 3) throw ServerError("некорректный ответ сервера");
        const auto len = Net::recv_uint(s.fd(), std::size_t{1} << power);
        if (len > Protocol::MAX_FILE_SIZE) throw ServerError("слишком большой файл в ответе сервера");
        d.data = Net::recv_bytes(s.fd(), static_cast<std::size_t>(len));
        d.params.iv = Net::recv_bytes(s.fd(), Protocol::IV_LEN);
        d.params.key = Net::recv_bytes(s.fd(), Protocol::key_bytes(d.params.desc));
        return d;
    }

    std::uint8_t delete_file(const std::string& token, const std::string& name) const {
        auto s = open();
        auto req = header(Protocol::DELETE_FILE, token.size(), name.size());
        Net::append(req, token); Net::append(req, name);
        Net::send_all(s.fd(), req);
        return read_header(s.fd(), Protocol::DELETE_FILE)[1];
    }

    struct FileInfo { std::string name; std::uint64_t size; std::string path; };

    std::pair<std::uint8_t, std::vector<FileInfo>> list(const std::string& token) const {
        auto s = open();
        auto req = header(Protocol::LIST_FILES, token.size());
        Net::append(req, token);
        Net::send_all(s.fd(), req);
        auto h = read_header(s.fd(), Protocol::LIST_FILES);
        std::vector<FileInfo> files;
        if (h[1] == Protocol::List::OK) {
            const std::size_t count = (std::size_t(h[2]) << 8) | h[3];
            for (std::size_t i = 0; i < count; i++) {
                FileInfo f;
                f.name = Net::recv_string(s.fd(), Net::recv_uint(s.fd(), 1));
                f.size = Net::recv_uint(s.fd(), 8);
                f.path = Net::recv_string(s.fd(), Net::recv_uint(s.fd(), 1));
                files.push_back(std::move(f));
            }
        }
        return {h[1], files};
    }

    std::uint8_t logout(const std::string& token) const {
        auto s = open();
        auto req = header(Protocol::LOGOUT, token.size());
        Net::append(req, token);
        Net::send_all(s.fd(), req);
        return read_header(s.fd(), Protocol::LOGOUT)[1];
    }
};

std::string message(std::uint8_t code, std::uint8_t err) {
    if (err == Protocol::BAD_TOKEN) return "Сессия недействительна. Войдите заново.";
    if (err == Protocol::BAD_REQUEST) return "Сервер отклонил запрос как некорректный.";
    switch (code) {
        case Protocol::REGISTER:
            if (err == Protocol::Register::OK) return "Пользователь успешно зарегистрирован.";
            if (err == Protocol::Register::USER_EXISTS) return "Такой пользователь уже существует.";
            break;
        case Protocol::LOGIN:
            if (err == Protocol::Login::OK) return "Вход выполнен.";
            if (err == Protocol::Login::NO_SUCH_LOGIN) return "Пользователь с таким логином не найден.";
            if (err == Protocol::Login::WRONG_PASSWORD) return "Неверный пароль.";
            break;
        case Protocol::PUT_FILE:
            if (err == Protocol::Put::OK) return "Файл загружен на сервер.";
            if (err == Protocol::Put::FILE_EXISTS) return "Файл с таким именем уже есть на сервере.";
            if (err == Protocol::Put::LIMIT_REACHED) return "Достигнут максимум файлов (" + std::to_string(Protocol::MAX_FILES_PER_USER) + ") для этого пользователя.";
            break;
        case Protocol::GET_FILE: case Protocol::TAKE_FILE: case Protocol::DELETE_FILE:
            if (err == Protocol::Get::OK) return "Готово.";
            if (err == Protocol::Get::NO_SUCH_FILE) return "Такого файла нет на сервере.";
            break;
        case Protocol::LIST_FILES: case Protocol::LOGOUT:
            if (err == 0) return "Готово.";
            break;
    }
    return "Неизвестная ошибка на стороне сервера.";
}

class App {
    Connection conn_;
    std::string token_, login_;

    bool logged_in() const { return !token_.empty(); }

    void check_token(std::uint8_t err) { if (err == Protocol::BAD_TOKEN) { token_.clear(); login_.clear(); } }

    std::string ask_login() {
        for (;;) {
            auto l = read_line("Логин: ");
            if (Protocol::valid_login(l)) return l;
            std::cout << "Логин: " << Protocol::LOGIN_MIN << "-" << Protocol::LOGIN_MAX
                      << " символов, латинские буквы, цифры и «_», начинается с буквы.\n";
        }
    }

    std::string ask_password(bool twice) {
        for (;;) {
            auto p = read_password("Пароль: ");
            if (!Protocol::valid_password(p)) {
                std::cout << "Пароль: " << Protocol::PASSWORD_MIN << "-" << Protocol::PASSWORD_MAX
                          << " печатных символов латиницы без пробелов.\n";
                continue;
            }
            if (twice && read_password("Повторите пароль: ") != p) { std::cout << "Пароли не совпадают.\n"; continue; }
            return p;
        }
    }

    std::string ask_remote_name(const std::string& prompt) {
        for (;;) {
            auto n = read_line(prompt);
            if (n.empty()) return "";
            if (Protocol::valid_filename(n)) return n;
            std::cout << "Недопустимое имя: до " << Protocol::FILENAME_MAX_LEN << " байт, без символов «/» и «\\».\n";
        }
    }

    void do_register() {
        std::cout << "\n--- Регистрация ---\n";
        const auto l = ask_login();
        const auto p = ask_password(true);
        const auto err = with_spinner("Регистрация...", [&] { return conn_.register_user(l, p); });
        std::cout << message(Protocol::REGISTER, err) << "\n";
    }

    void do_login() {
        std::cout << "\n--- Вход ---\n";
        const auto l = ask_login();
        const auto p = ask_password(false);
        const auto [err, token] = with_spinner("Вход...", [&] { return conn_.login(l, p); });
        std::cout << message(Protocol::LOGIN, err) << "\n";
        if (err == Protocol::Login::OK) { token_ = token; login_ = l; }
    }

    void do_list() {
        const auto [err, files] = with_spinner("Получение списка...", [&] { return conn_.list(token_); });
        check_token(err);
        if (err != Protocol::List::OK) { std::cout << message(Protocol::LIST_FILES, err) << "\n"; return; }
        if (files.empty()) { std::cout << "На сервере нет ваших файлов.\n"; return; }
        std::cout << "\nФайлы пользователя " << login_ << " (" << files.size() << "):\n";
        std::size_t i = 1;
        for (const auto& f : files)
            std::cout << "  " << i++ << ". " << f.name << "\n"
                      << "       размер: " << f.size << " байт (" << human_size(f.size) << ")\n"
                      << "       путь:   " << f.path << "\n";
    }

    void do_put() {
        std::cout << "\n--- Загрузка файла на сервер ---\n";
        const auto local = read_line("Путь к файлу на компьютере (пусто — отмена): ");
        if (local.empty()) return;
        std::error_code ec;
        if (!fs::is_regular_file(local, ec)) { std::cout << "Файл не найден или это не обычный файл.\n"; return; }
        const auto size = fs::file_size(local, ec);
        if (ec || size > Protocol::MAX_FILE_SIZE - 16) { std::cout << "Файл слишком большой (максимум " << human_size(Protocol::MAX_FILE_SIZE - 16) << ").\n"; return; }

        std::string name = fs::path(local).filename().string();
        if (!Protocol::valid_filename(name)) { std::cout << "Имя файла недопустимо, задайте другое.\n"; name.clear(); }
        auto custom = ask_remote_name("Имя на сервере [" + (name.empty() ? std::string("?") : name) + "] (Enter — оставить): ");
        if (!custom.empty()) name = custom;
        if (name.empty()) { std::cout << "Отменено.\n"; return; }

        std::ifstream in(local, std::ios::binary);
        if (!in) { std::cout << "Не удалось открыть файл для чтения.\n"; return; }
        Bytes plain((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());

        const auto params = CipherSuite::random_params();
        std::cout << "Выбран алгоритм: " << CipherSuite::human_name(params.desc) << "\n";
        const auto cipher = with_spinner("Шифрование...", [&] { return CipherSuite::process(params, plain, true); });
        const auto err = with_spinner("Отправка на сервер...", [&] { return conn_.put_file(token_, name, params, cipher); });
        check_token(err);
        std::cout << message(Protocol::PUT_FILE, err) << "\n";
    }

    void do_get(bool remove) {
        std::cout << (remove ? "\n--- Скачивание файла с удалением с сервера ---\n" : "\n--- Скачивание файла ---\n");
        const auto name = ask_remote_name("Имя файла на сервере (пусто — отмена): ");
        if (name.empty()) return;
        if (remove && !confirm("После скачивания файл будет удалён с сервера. Продолжить?")) return;

        fs::path target = fs::path("downloads") / name;
        auto custom = read_line("Куда сохранить [" + target.string() + "] (Enter — оставить): ");
        if (!custom.empty()) target = custom;
        std::error_code ec;
        if (fs::is_directory(target, ec)) target /= name;
        if (fs::exists(target, ec) && !confirm("Файл " + target.string() + " уже существует. Перезаписать?")) return;

        auto d = with_spinner("Загрузка с сервера...", [&] { return conn_.get_file(token_, name, remove); });
        const std::uint8_t code = remove ? Protocol::TAKE_FILE : Protocol::GET_FILE;
        check_token(d.err);
        if (d.err != Protocol::Get::OK) { std::cout << message(code, d.err) << "\n"; return; }

        std::cout << "Файл зашифрован алгоритмом " << CipherSuite::human_name(d.params.desc) << "\n";
        Bytes plain;
        try {
            plain = with_spinner("Расшифрование...", [&] { return CipherSuite::process(d.params, d.data, false); });
        } catch (const std::exception& e) {
            std::cout << "Не удалось расшифровать файл: " << e.what() << "\n";
            return;
        }
        if (target.has_parent_path()) fs::create_directories(target.parent_path(), ec);
        std::ofstream out(target, std::ios::binary);
        if (!out) { std::cout << "Не удалось записать файл " << target.string() << "\n"; return; }
        out.write(reinterpret_cast<const char*>(plain.data()), static_cast<std::streamsize>(plain.size()));
        std::cout << "Сохранено: " << target.string() << " (" << human_size(plain.size()) << ")"
                  << (remove ? ", файл удалён с сервера." : ".") << "\n";
    }

    void do_delete() {
        std::cout << "\n--- Удаление файла с сервера ---\n";
        const auto name = ask_remote_name("Имя файла (пусто — отмена): ");
        if (name.empty() || !confirm("Удалить «" + name + "» с сервера без возможности восстановления?")) return;
        const auto err = with_spinner("Удаление...", [&] { return conn_.delete_file(token_, name); });
        check_token(err);
        std::cout << (err == Protocol::Get::OK ? "Файл удалён." : message(Protocol::DELETE_FILE, err)) << "\n";
    }

    void do_logout() {
        const auto err = with_spinner("Выход...", [&] { return conn_.logout(token_); });
        token_.clear(); login_.clear();
        std::cout << (err == Protocol::Logout::OK || err == Protocol::BAD_TOKEN ? "Вы вышли из аккаунта." : message(Protocol::LOGOUT, err)) << "\n";
    }

    void do_server_settings() {
        auto h = read_line("Адрес сервера [" + conn_.host() + "]: ");
        auto p = read_line("Порт [" + conn_.port() + "]: ");
        if (!p.empty() && (p.find_first_not_of("0123456789") != std::string::npos || p.size() > 5 || std::stoi(p) == 0 || std::stoi(p) > 65535)) {
            std::cout << "Некорректный порт.\n"; return;
        }
        conn_ = Connection(h.empty() ? conn_.host() : h, p.empty() ? conn_.port() : p);
        token_.clear(); login_.clear();
        check_server();
    }

    void check_server() {
        try { with_spinner("Проверка связи с сервером...", [&] { conn_.ping(); return 0; });
              std::cout << "Сервер " << conn_.host() << ":" << conn_.port() << " доступен.\n"; }
        catch (const std::exception& e) { std::cout << "Внимание: " << e.what() << "\n"; }
    }

    void safely(const std::function<void()>& action) {
        try { action(); }
        catch (const InputClosed&) { throw; }
        catch (const Net::NetError& e) { std::cout << "Ошибка связи с сервером: " << e.what() << "\n"; }
        catch (const std::exception& e) { std::cout << "Ошибка: " << e.what() << "\n"; }
    }

public:
    App(std::string host, std::string port) : conn_(std::move(host), std::move(port)) {}

    void run() {
        std::cout << "=== Защищённый файлообменник (Serpent / Camellia, режим PCBC) ===\n";
        check_server();
        for (;;) {
            std::cout << "\n";
            if (!logged_in()) {
                std::cout << "1. Регистрация\n2. Вход\n3. Настройки сервера\n0. Выход из программы\n";
                const auto c = read_line("> ");
                if (c == "1") safely([&] { do_register(); });
                else if (c == "2") safely([&] { do_login(); });
                else if (c == "3") safely([&] { do_server_settings(); });
                else if (c == "0") return;
                else std::cout << "Нет такого пункта меню.\n";
            } else {
                std::cout << "Пользователь: " << login_ << "\n"
                          << "1. Список файлов\n2. Загрузить файл на сервер\n3. Скачать файл\n"
                          << "4. Скачать файл и удалить с сервера\n5. Удалить файл с сервера\n"
                          << "6. Выйти из аккаунта\n0. Выход из программы\n";
                const auto c = read_line("> ");
                if (c == "1") safely([&] { do_list(); });
                else if (c == "2") safely([&] { do_put(); });
                else if (c == "3") safely([&] { do_get(false); });
                else if (c == "4") safely([&] { do_get(true); });
                else if (c == "5") safely([&] { do_delete(); });
                else if (c == "6") safely([&] { do_logout(); });
                else if (c == "0") { safely([&] { do_logout(); }); return; }
                else std::cout << "Нет такого пункта меню.\n";
            }
        }
    }
};

int main(int argc, char** argv) {
    std::signal(SIGPIPE, SIG_IGN);
    try {
        App app(argc > 1 ? argv[1] : "127.0.0.1", argc > 2 ? argv[2] : "5050");
        app.run();
    } catch (const InputClosed&) {
        std::cout << "\nВвод завершён.\n";
    } catch (const std::exception& e) {
        std::cerr << "Непредвиденная ошибка: " << e.what() << "\n";
        return 1;
    }
    std::cout << "До свидания!\n";
    return 0;
}
