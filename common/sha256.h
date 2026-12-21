#pragma once
#include <array>
#include <cstdint>
#include <random>
#include <string>
#include <vector>

namespace Hash {

    class SHA256 {
        static constexpr std::uint32_t K[64] = {
            0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
            0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
            0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
            0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
            0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
            0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
            0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
            0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

        std::array<std::uint32_t, 8> h{0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                                       0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
        std::vector<std::uint8_t> buffer;
        std::uint64_t total_bits = 0;

        static std::uint32_t rotr(std::uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }

        void compress(const std::uint8_t* block) {
            std::uint32_t w[64];
            for (int i = 0; i < 16; i++)
                w[i] = (std::uint32_t(block[4*i]) << 24) | (std::uint32_t(block[4*i+1]) << 16) |
                       (std::uint32_t(block[4*i+2]) << 8) | block[4*i+3];
            for (int i = 16; i < 64; i++) {
                std::uint32_t s0 = rotr(w[i-15], 7) ^ rotr(w[i-15], 18) ^ (w[i-15] >> 3);
                std::uint32_t s1 = rotr(w[i-2], 17) ^ rotr(w[i-2], 19) ^ (w[i-2] >> 10);
                w[i] = w[i-16] + s0 + w[i-7] + s1;
            }
            auto [a, b, c, d, e, f, g, hh] = h;
            for (int i = 0; i < 64; i++) {
                std::uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
                std::uint32_t ch = (e & f) ^ (~e & g);
                std::uint32_t t1 = hh + S1 + ch + K[i] + w[i];
                std::uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
                std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
                std::uint32_t t2 = S0 + maj;
                hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
            }
            h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
        }

    public:
        void update(const std::uint8_t* data, std::size_t len) {
            total_bits += std::uint64_t(len) * 8;
            buffer.insert(buffer.end(), data, data + len);
            std::size_t off = 0;
            while (buffer.size() - off >= 64) { compress(buffer.data() + off); off += 64; }
            buffer.erase(buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(off));
        }
        void update(const std::string& s) { update(reinterpret_cast<const std::uint8_t*>(s.data()), s.size()); }

        std::array<std::uint8_t, 32> digest() {
            std::uint64_t bits = total_bits;
            buffer.push_back(0x80);
            while (buffer.size() % 64 != 56) buffer.push_back(0);
            for (int i = 7; i >= 0; i--) buffer.push_back(std::uint8_t(bits >> (8 * i)));
            for (std::size_t off = 0; off < buffer.size(); off += 64) compress(buffer.data() + off);
            std::array<std::uint8_t, 32> out{};
            for (int i = 0; i < 8; i++)
                for (int j = 0; j < 4; j++) out[4*i+j] = std::uint8_t(h[i] >> (24 - 8 * j));
            return out;
        }
    };

    inline std::string to_hex(const std::uint8_t* p, std::size_t n) {
        static const char* d = "0123456789abcdef";
        std::string s; s.reserve(n * 2);
        for (std::size_t i = 0; i < n; i++) { s.push_back(d[p[i] >> 4]); s.push_back(d[p[i] & 15]); }
        return s;
    }
    template <class C> std::string to_hex(const C& c) { return to_hex(c.data(), c.size()); }

    inline std::string sha256_hex(const std::string& s) { SHA256 h; h.update(s); return to_hex(h.digest()); }

    constexpr int PASSWORD_ITERATIONS = 10000;

    inline std::string hash_with_salt(const std::string& password, const std::string& salt_hex) {
        std::string state = salt_hex + password;
        for (int i = 0; i < PASSWORD_ITERATIONS; i++) {
            SHA256 h; h.update(state);
            auto d = h.digest();
            state.assign(reinterpret_cast<const char*>(d.data()), d.size());
        }
        return to_hex(reinterpret_cast<const std::uint8_t*>(state.data()), state.size());
    }

    inline std::string make_password_record(const std::string& password) {
        std::random_device rd;
        std::array<std::uint8_t, 16> salt{};
        for (auto& b : salt) b = static_cast<std::uint8_t>(rd());
        const auto salt_hex = to_hex(salt);
        return salt_hex + "$" + hash_with_salt(password, salt_hex);
    }

    inline bool check_password(const std::string& password, const std::string& record) {
        const auto pos = record.find('$');
        if (pos == std::string::npos) return false;
        const auto expected = record.substr(pos + 1);
        const auto actual = hash_with_salt(password, record.substr(0, pos));
        if (expected.size() != actual.size()) return false;
        unsigned char diff = 0;
        for (std::size_t i = 0; i < actual.size(); i++) diff |= expected[i] ^ actual[i];
        return diff == 0;
    }
}
