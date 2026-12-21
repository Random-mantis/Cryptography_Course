#pragma once
#include <cstdint>
#include <string>

namespace Protocol {

    enum Request : std::uint8_t {
        REGISTER   = 1,
        LOGIN      = 2,
        PUT_FILE   = 3,
        GET_FILE   = 4,
        TAKE_FILE  = 5,
        DELETE_FILE= 6,
        LIST_FILES = 7,
        LOGOUT     = 8
    };

    namespace Register { enum : std::uint8_t { OK = 0, USER_EXISTS = 1, UNKNOWN = 2 }; }
    namespace Login    { enum : std::uint8_t { OK = 0, NO_SUCH_LOGIN = 1, WRONG_PASSWORD = 2, UNKNOWN = 3 }; }
    namespace Put      { enum : std::uint8_t { OK = 0, FILE_EXISTS = 1, LIMIT_REACHED = 2, UNKNOWN = 3 }; }
    namespace Get      { enum : std::uint8_t { OK = 0, NO_SUCH_FILE = 1, UNKNOWN = 2 }; }
    namespace List     { enum : std::uint8_t { OK = 0, UNKNOWN = 1 }; }
    namespace Logout   { enum : std::uint8_t { OK = 0, UNKNOWN = 1 }; }

    constexpr std::uint8_t BAD_TOKEN   = 0xFE;
    constexpr std::uint8_t BAD_REQUEST = 0xFF;

    constexpr std::size_t LOGIN_MIN = 3,    LOGIN_MAX = 32;
    constexpr std::size_t PASSWORD_MIN = 6, PASSWORD_MAX = 64;
    constexpr std::size_t FILENAME_MAX_LEN = 200;
    constexpr std::size_t TOKEN_LEN = 32;
    constexpr std::size_t MAX_FILES_PER_USER = 32;
    constexpr std::uint64_t MAX_FILE_SIZE = 256ull * 1024 * 1024;
    constexpr std::size_t IV_LEN = 16;
    constexpr std::size_t CIPHER_DESC_LEN = 4;

    inline bool valid_login(const std::string& s) {
        if (s.size() < LOGIN_MIN || s.size() > LOGIN_MAX) return false;
        auto alpha = [](char c){ return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); };
        if (!alpha(s[0])) return false;
        for (char c : s)
            if (!(alpha(c) || (c >= '0' && c <= '9') || c == '_')) return false;
        return true;
    }

    inline bool valid_password(const std::string& s) {
        if (s.size() < PASSWORD_MIN || s.size() > PASSWORD_MAX) return false;
        for (unsigned char c : s) if (c < 0x21 || c > 0x7E) return false;
        return true;
    }

    inline bool valid_filename(const std::string& s) {
        if (s.empty() || s.size() > FILENAME_MAX_LEN) return false;
        if (s == "." || s == "..") return false;
        for (unsigned char c : s) if (c == '/' || c == '\\' || c < 0x20 || c == 0x7F) return false;
        return true;
    }

    inline bool valid_cipher_desc(const std::string& d) {
        if (d.size() != CIPHER_DESC_LEN) return false;
        if (d[0] != 'S' && d[0] != 'C') return false;
        const auto bits = d.substr(1);
        return bits == "128" || bits == "192" || bits == "256";
    }

    inline std::size_t key_bytes(const std::string& desc) { return std::stoul(desc.substr(1)) / 8; }

    inline std::uint8_t length_field_power(std::uint64_t n) {
        if (n <= 0xFFull) return 0;
        if (n <= 0xFFFFull) return 1;
        if (n <= 0xFFFFFFFFull) return 2;
        return 3;
    }
}
