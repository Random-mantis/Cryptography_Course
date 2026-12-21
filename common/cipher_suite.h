#pragma once
#include <Camellia.h>
#include <Serpent.h>
#include <protocol.h>

#include <future>
#include <random>
#include <string>
#include <vector>

namespace CipherSuite {

    struct Params {
        std::string desc;
        std::vector<std::uint8_t> key;
        std::vector<std::uint8_t> iv;
    };

    inline Params random_params() {
        std::random_device rd;
        std::mt19937 gen(rd());
        Params p;
        const char alg = std::uniform_int_distribution<int>(0, 1)(gen) ? 'S' : 'C';
        static const char* lens[] = {"128", "192", "256"};
        p.desc = std::string(1, alg) + lens[std::uniform_int_distribution<int>(0, 2)(gen)];
        std::uniform_int_distribution<int> byte(0, 255);
        p.key.resize(Protocol::key_bytes(p.desc));
        for (auto& b : p.key) b = static_cast<std::uint8_t>(byte(gen));
        p.iv.resize(Protocol::IV_LEN);
        for (auto& b : p.iv) b = static_cast<std::uint8_t>(byte(gen));
        return p;
    }

    namespace Detail {
        template <class Cipher>
        std::vector<std::uint8_t> run(const Params& p, const std::vector<std::uint8_t>& in, bool encrypt) {
            std::array<std::uint8_t, Cipher::key_len / 8> key{};
            std::array<std::uint8_t, Cipher::input_len / 8> iv{};
            if (p.key.size() != key.size() || p.iv.size() != iv.size())
                throw std::invalid_argument("неверная длина ключа или вектора инициализации");
            std::copy(p.key.begin(), p.key.end(), key.begin());
            std::copy(p.iv.begin(), p.iv.end(), iv.begin());
            Cipher c(key, Constants::EncryptMode::PCBC, Constants::PackingMode::PKC7S, iv);
            std::vector<std::uint8_t> out;
            auto fut = encrypt ? c.encryptor(in, out) : c.decryptor(in, out);
            fut.get();
            return out;
        }
    }

    inline std::vector<std::uint8_t> process(const Params& p, const std::vector<std::uint8_t>& in, bool encrypt) {
        if (!Protocol::valid_cipher_desc(p.desc)) throw std::invalid_argument("неизвестный шифр: " + p.desc);
        const auto bits = p.desc.substr(1);
        if (p.desc[0] == 'S') {
            if (bits == "128") return Detail::run<Serpent::Serpent128>(p, in, encrypt);
            if (bits == "192") return Detail::run<Serpent::Serpent192>(p, in, encrypt);
            return Detail::run<Serpent::Serpent256>(p, in, encrypt);
        }
        if (bits == "128") return Detail::run<Camellia::Camilla128>(p, in, encrypt);
        if (bits == "192") return Detail::run<Camellia::Camilla192>(p, in, encrypt);
        return Detail::run<Camellia::Camilla256>(p, in, encrypt);
    }

    inline std::string human_name(const std::string& desc) {
        return std::string(desc[0] == 'S' ? "Serpent" : "Camellia") + "-" + desc.substr(1) + " (PCBC)";
    }
}
