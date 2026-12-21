#pragma once
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

#include <netdb.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/time.h>
#include <unistd.h>

namespace Net {

    struct NetError : std::runtime_error { using std::runtime_error::runtime_error; };

    class Socket {
        int fd_ = -1;
    public:
        Socket() = default;
        explicit Socket(int fd) : fd_(fd) {}
        Socket(const Socket&) = delete;
        Socket& operator=(const Socket&) = delete;
        Socket(Socket&& o) noexcept : fd_(o.fd_) { o.fd_ = -1; }
        Socket& operator=(Socket&& o) noexcept { if (this != &o) { close(); fd_ = o.fd_; o.fd_ = -1; } return *this; }
        ~Socket() { close(); }
        int fd() const { return fd_; }
        bool valid() const { return fd_ >= 0; }
        void close() { if (fd_ >= 0) { ::close(fd_); fd_ = -1; } }
    };

    inline void set_timeout(int fd, int seconds) {
        timeval tv{}; tv.tv_sec = seconds;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    }

    inline void send_all(int fd, const void* data, std::size_t len) {
        const auto* p = static_cast<const std::uint8_t*>(data);
        while (len > 0) {
            ssize_t n = ::send(fd, p, len, MSG_NOSIGNAL);
            if (n < 0) { if (errno == EINTR) continue; throw NetError(std::string("send: ") + std::strerror(errno)); }
            p += n; len -= static_cast<std::size_t>(n);
        }
    }
    inline void send_all(int fd, const std::vector<std::uint8_t>& v) { send_all(fd, v.data(), v.size()); }

    inline void recv_all(int fd, void* data, std::size_t len) {
        auto* p = static_cast<std::uint8_t*>(data);
        while (len > 0) {
            ssize_t n = ::recv(fd, p, len, 0);
            if (n == 0) throw NetError("соединение закрыто удалённой стороной");
            if (n < 0) { if (errno == EINTR) continue; throw NetError(std::string("recv: ") + std::strerror(errno)); }
            p += n; len -= static_cast<std::size_t>(n);
        }
    }
    inline std::vector<std::uint8_t> recv_bytes(int fd, std::size_t len) {
        std::vector<std::uint8_t> v(len);
        if (len) recv_all(fd, v.data(), len);
        return v;
    }
    inline std::string recv_string(int fd, std::size_t len) {
        std::string s(len, '\0');
        if (len) recv_all(fd, s.data(), len);
        return s;
    }

    inline void put_uint(std::vector<std::uint8_t>& out, std::uint64_t v, std::size_t width) {
        for (std::size_t i = width; i-- > 0;) out.push_back(static_cast<std::uint8_t>(v >> (8 * i)));
    }
    inline std::uint64_t recv_uint(int fd, std::size_t width) {
        std::uint8_t buf[8];
        recv_all(fd, buf, width);
        std::uint64_t v = 0;
        for (std::size_t i = 0; i < width; i++) v = (v << 8) | buf[i];
        return v;
    }
    inline void append(std::vector<std::uint8_t>& out, const std::string& s) { out.insert(out.end(), s.begin(), s.end()); }
    inline void append(std::vector<std::uint8_t>& out, const std::vector<std::uint8_t>& v) { out.insert(out.end(), v.begin(), v.end()); }

    inline Socket connect_to(const std::string& host, const std::string& port) {
        addrinfo hints{}, *res = nullptr;
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        int rc = getaddrinfo(host.c_str(), port.c_str(), &hints, &res);
        if (rc != 0) throw NetError(std::string("не удалось разрешить адрес: ") + gai_strerror(rc));
        Socket s;
        for (addrinfo* p = res; p; p = p->ai_next) {
            int fd = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
            if (fd < 0) continue;
            if (::connect(fd, p->ai_addr, p->ai_addrlen) == 0) { s = Socket(fd); break; }
            ::close(fd);
        }
        freeaddrinfo(res);
        if (!s.valid()) throw NetError("сервер " + host + ":" + port + " недоступен");
        return s;
    }

    inline Socket listen_on(const std::string& port, int backlog = 32) {
        addrinfo hints{}, *res = nullptr;
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_flags = AI_PASSIVE;
        int rc = getaddrinfo(nullptr, port.c_str(), &hints, &res);
        if (rc != 0) throw NetError(std::string("getaddrinfo: ") + gai_strerror(rc));
        Socket s;
        for (addrinfo* p = res; p; p = p->ai_next) {
            int fd = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
            if (fd < 0) continue;
            int yes = 1, no = 0;
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
            if (p->ai_family == AF_INET6) setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &no, sizeof no);
            if (::bind(fd, p->ai_addr, p->ai_addrlen) == 0 && ::listen(fd, backlog) == 0) { s = Socket(fd); break; }
            ::close(fd);
        }
        freeaddrinfo(res);
        if (!s.valid()) throw NetError("не удалось открыть порт " + port);
        return s;
    }
}
