#pragma once
#include <base.h>
#include <concepts.h>
#include <cstdint>
#include <array>
#include <concepts>
#include <stdexcept>

namespace Serpent{

    namespace S_Consts = Constants::Serpent;

    namespace Detail{
        using Words = std::array<std::uint32_t, 4>;

        constexpr std::uint32_t PHI = 0x9E3779B9u;

        inline std::uint32_t rotl(std::uint32_t x, unsigned n){ return (x << n) | (x >> (32 - n)); }
        inline std::uint32_t rotr(std::uint32_t x, unsigned n){ return (x >> n) | (x << (32 - n)); }

        constexpr std::array<std::array<std::uint8_t, 16>, 8> make_inverse(){
            std::array<std::array<std::uint8_t, 16>, 8> inv{};
            for (std::size_t s = 0; s < 8; s++)
                for (std::uint8_t i = 0; i < 16; i++)
                    inv[s][S_Consts::SERPENT_SBOX[s][i]] = i;
            return inv;
        }
        constexpr auto SERPENT_SBOX_INV = make_inverse();

        inline Words apply_sbox(const Words& x, const std::array<std::uint8_t, 16>& box){
            Words y{};
            for (unsigned j = 0; j < 32; j++){
                const unsigned nibble = ((x[0] >> j) & 1u) | (((x[1] >> j) & 1u) << 1) |
                                        (((x[2] >> j) & 1u) << 2) | (((x[3] >> j) & 1u) << 3);
                const unsigned out = box[nibble];
                for (unsigned w = 0; w < 4; w++) y[w] |= ((out >> w) & 1u) << j;
            }
            return y;
        }

        inline void linear_transform(Words& x){
            x[0] = rotl(x[0], 13);
            x[2] = rotl(x[2], 3);
            x[1] = x[1] ^ x[0] ^ x[2];
            x[3] = x[3] ^ x[2] ^ (x[0] << 3);
            x[1] = rotl(x[1], 1);
            x[3] = rotl(x[3], 7);
            x[0] = x[0] ^ x[1] ^ x[3];
            x[2] = x[2] ^ x[3] ^ (x[1] << 7);
            x[0] = rotl(x[0], 5);
            x[2] = rotl(x[2], 22);
        }

        inline void inverse_linear_transform(Words& x){
            x[2] = rotr(x[2], 22);
            x[0] = rotr(x[0], 5);
            x[2] = x[2] ^ x[3] ^ (x[1] << 7);
            x[0] = x[0] ^ x[1] ^ x[3];
            x[3] = rotr(x[3], 7);
            x[1] = rotr(x[1], 1);
            x[3] = x[3] ^ x[2] ^ (x[0] << 3);
            x[1] = x[1] ^ x[0] ^ x[2];
            x[2] = rotr(x[2], 3);
            x[0] = rotr(x[0], 13);
        }

        inline Words load(const std::array<std::uint8_t, 16>& b){
            Words w{};
            for (std::size_t i = 0; i < 4; i++)
                w[i] = std::uint32_t(b[4*i]) | (std::uint32_t(b[4*i+1]) << 8) |
                       (std::uint32_t(b[4*i+2]) << 16) | (std::uint32_t(b[4*i+3]) << 24);
            return w;
        }

        inline std::array<std::uint8_t, 16> store(const Words& w){
            std::array<std::uint8_t, 16> b{};
            for (std::size_t i = 0; i < 4; i++)
                for (std::size_t j = 0; j < 4; j++) b[4*i+j] = std::uint8_t(w[i] >> (8*j));
            return b;
        }
    }

    template <std::size_t KeyLen>
    struct Serpent_Generator_Base{
        static_assert(KeyLen == 128 || KeyLen == 192 || KeyLen == 256);
        constexpr static std::size_t round_key_len = 128;
        constexpr static std::size_t round_keys_count = 33;
        constexpr static std::size_t key_len = KeyLen;

        std::array<std::array<std::uint8_t, round_key_len / 8>, round_keys_count>
        generate_round_keys(const std::array<std::uint8_t, key_len / 8>& key) const {
            std::array<std::uint8_t, 32> full{};
            std::copy(key.begin(), key.end(), full.begin());
            if constexpr (KeyLen < 256) full[KeyLen / 8] = 0x01;

            std::array<std::uint32_t, 140> w{};
            for (std::size_t i = 0; i < 8; i++)
                w[i] = std::uint32_t(full[4*i]) | (std::uint32_t(full[4*i+1]) << 8) |
                       (std::uint32_t(full[4*i+2]) << 16) | (std::uint32_t(full[4*i+3]) << 24);
            for (std::size_t i = 8; i < 140; i++)
                w[i] = Detail::rotl(w[i-8] ^ w[i-5] ^ w[i-3] ^ w[i-1] ^ Detail::PHI ^ std::uint32_t(i - 8), 11);

            std::array<std::array<std::uint8_t, round_key_len / 8>, round_keys_count> result{};
            for (std::size_t i = 0; i < round_keys_count; i++){
                Detail::Words words{w[8 + 4*i], w[8 + 4*i + 1], w[8 + 4*i + 2], w[8 + 4*i + 3]};
                const std::size_t box = (3 + 32 - i) % 8;
                result[i] = Detail::store(Detail::apply_sbox(words, S_Consts::SERPENT_SBOX[box]));
            }
            return result;
        }
    };

    struct Serpent_Generator128: Serpent_Generator_Base<128>{};
    struct Serpent_Generator192: Serpent_Generator_Base<192>{};
    struct Serpent_Generator256: Serpent_Generator_Base<256>{};

    struct Serpent_Encryption{
        constexpr static std::size_t input_len = 128;
        constexpr static std::size_t output_len = 128;
        constexpr static std::size_t round_key_len = 128;

        std::array<std::uint8_t, output_len / 8> transform(
            const std::array<std::uint8_t, input_len / 8>& block,
            const std::array<std::uint8_t, round_key_len / 8>& round_key,
            std::size_t round = 0, bool last = false) const {
            auto x = Detail::load(block);
            const auto k = Detail::load(round_key);
            for (std::size_t j = 0; j < 4; j++) x[j] ^= k[j];
            x = Detail::apply_sbox(x, S_Consts::SERPENT_SBOX[round % 8]);
            if (!last) Detail::linear_transform(x);
            return Detail::store(x);
        }

        std::array<std::uint8_t, input_len / 8> inverse_transform(
            const std::array<std::uint8_t, output_len / 8>& block,
            const std::array<std::uint8_t, round_key_len / 8>& round_key,
            std::size_t round = 0, bool last = false) const {
            auto x = Detail::load(block);
            if (!last) Detail::inverse_linear_transform(x);
            x = Detail::apply_sbox(x, Detail::SERPENT_SBOX_INV[round % 8]);
            const auto k = Detail::load(round_key);
            for (std::size_t j = 0; j < 4; j++) x[j] ^= k[j];
            return Detail::store(x);
        }
    };

    template <class T, class U>
    requires Keys_Generator<T> && encryption<U>
    class SPNet{
        private:
            T generator;
            U cipher;
            std::array<std::array<std::uint8_t, T::round_key_len / 8>, T::round_keys_count> round_keys{};
            static constexpr std::size_t rounds = 32;

            static std::array<std::uint8_t, 16> xor_block(const std::array<std::uint8_t, 16>& a,
                                                          const std::array<std::uint8_t, 16>& b){
                std::array<std::uint8_t, 16> r{};
                for (std::size_t i = 0; i < 16; i++) r[i] = a[i] ^ b[i];
                return r;
            }

        public:
            static constexpr std::size_t key_len = T::key_len;
            static constexpr std::size_t input_len = U::input_len;
            static constexpr std::size_t output_len = U::output_len;
            static constexpr std::size_t round_key_len = T::round_key_len;
            static constexpr std::size_t round_keys_count = T::round_keys_count;

            SPNet(T _generator = T{}, U _cipher = U{}): generator(_generator), cipher(_cipher){}

            void generate_round_keys(const std::array<std::uint8_t, key_len / 8>& key){
                round_keys = generator.generate_round_keys(key);
            }

            std::array<std::uint8_t, output_len / 8> encrypt(const std::array<std::uint8_t, input_len / 8>& block) const {
                auto x = block;
                for (std::size_t r = 0; r < rounds; r++)
                    x = cipher.transform(x, round_keys[r], r, r == rounds - 1);
                return xor_block(x, round_keys[rounds]);
            }

            std::array<std::uint8_t, input_len / 8> decrypt(const std::array<std::uint8_t, output_len / 8>& block) const {
                auto x = xor_block(block, round_keys[rounds]);
                for (std::size_t r = rounds; r-- > 0;)
                    x = cipher.inverse_transform(x, round_keys[r], r, r == rounds - 1);
                return x;
            }
    };

    using Serpent128 = Base::SimmetricEncryption<SPNet<Serpent_Generator128, Serpent_Encryption>>;
    using Serpent192 = Base::SimmetricEncryption<SPNet<Serpent_Generator192, Serpent_Encryption>>;
    using Serpent256 = Base::SimmetricEncryption<SPNet<Serpent_Generator256, Serpent_Encryption>>;
}
