#include <base.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <utility>

namespace Camellia {

    namespace C_Consts = Constants::Camellia;

    namespace Detail {
        using Block128 = std::array<std::uint8_t, 16>;

        inline std::uint64_t load_be64(const std::uint8_t* bytes) {
            std::uint64_t value = 0;
            for (std::size_t i = 0; i < 8; ++i) {
                value = (value << 8) | bytes[i];
            }
            return value;
        }

        inline void store_be64(std::uint64_t value, std::uint8_t* bytes) {
            for (std::size_t i = 8; i-- > 0;) {
                bytes[i] = static_cast<std::uint8_t>(value);
                value >>= 8;
            }
        }

        inline Block128 xor128(const Block128& lhs, const Block128& rhs) {
            Block128 result{};
            for (std::size_t i = 0; i < result.size(); ++i) {
                result[i] = lhs[i] ^ rhs[i];
            }
            return result;
        }

        inline Block128 rotate_left128(const Block128& value, unsigned int shift) {
            shift %= 128;
            const auto byte_shift = shift / 8;
            const auto bit_shift = shift % 8;
            Block128 result{};

            for (std::size_t i = 0; i < result.size(); ++i) {
                const auto first = value[(i + byte_shift) % value.size()];
                if (bit_shift == 0) {
                    result[i] = first;
                } else {
                    const auto second = value[(i + byte_shift + 1) % value.size()];
                    result[i] = static_cast<std::uint8_t>(
                        (first << bit_shift) | (second >> (8 - bit_shift)));
                }
            }
            return result;
        }

        inline std::uint8_t rotate_left8(std::uint8_t value, unsigned int shift) {
            shift %= 8;
            if (shift == 0) {
                return value;
            }
            return static_cast<std::uint8_t>((value << shift) | (value >> (8 - shift)));
        }

        inline std::uint64_t fl(std::uint64_t input, std::uint64_t key) {
            auto x1 = static_cast<std::uint32_t>(input >> 32);
            auto x2 = static_cast<std::uint32_t>(input);
            const auto k1 = static_cast<std::uint32_t>(key >> 32);
            const auto k2 = static_cast<std::uint32_t>(key);
            x2 ^= static_cast<std::uint32_t>((x1 & k1) << 1 | (x1 & k1) >> 31);
            x1 ^= x2 | k2;
            return (static_cast<std::uint64_t>(x1) << 32) | x2;
        }

        inline std::uint64_t fl_inv(std::uint64_t input, std::uint64_t key) {
            auto y1 = static_cast<std::uint32_t>(input >> 32);
            auto y2 = static_cast<std::uint32_t>(input);
            const auto k1 = static_cast<std::uint32_t>(key >> 32);
            const auto k2 = static_cast<std::uint32_t>(key);
            y1 ^= y2 | k2;
            y2 ^= static_cast<std::uint32_t>((y1 & k1) << 1 | (y1 & k1) >> 31);
            return (static_cast<std::uint64_t>(y1) << 32) | y2;
        }
    }

    inline std::uint8_t SBOX_value(std::size_t sbox, std::size_t index) {
        if (index > 0xff) {
            std::abort();
        }
        const auto value = static_cast<std::uint8_t>(index);
        switch (sbox) {
        case 0:
            return C_Consts::main_SBOX[value];
        case 1:
            return Detail::rotate_left8(C_Consts::main_SBOX[value], 1);
        case 2:
            return Detail::rotate_left8(C_Consts::main_SBOX[value], 7);
        case 3:
            return C_Consts::main_SBOX[Detail::rotate_left8(value, 1)];
        default:
            std::abort();
        }
        return 0;
    }

    template<std::size_t Length>
    std::pair<std::array<std::uint8_t, Length / 2>,
              std::array<std::uint8_t, Length / 2>>
    cut_on_two(const std::array<std::uint8_t, Length>& value) {
        static_assert(Length % 2 == 0);
        std::pair<std::array<std::uint8_t, Length / 2>,
                  std::array<std::uint8_t, Length / 2>> result{};
        std::copy_n(value.begin(), Length / 2, result.first.begin());
        std::copy_n(value.begin() + Length / 2, Length / 2, result.second.begin());
        return result;
    }

    template<std::size_t Length>
    std::array<std::uint8_t, Length> Xor(
        const std::array<std::uint8_t, Length>& lhs,
        const std::array<std::uint8_t, Length>& rhs) {
        std::array<std::uint8_t, Length> result{};
        for (std::size_t i = 0; i < Length; ++i) {
            result[i] = lhs[i] ^ rhs[i];
        }
        return result;
    }

    struct Camilla_Encryption {
        constexpr static std::size_t input_len = 64;
        constexpr static std::size_t output_len = 64;
        constexpr static std::size_t round_key_len = 64;

        std::array<std::uint8_t, output_len / 8> transform(
            const std::array<std::uint8_t, input_len / 8>& block,
            const std::array<std::uint8_t, round_key_len / 8>& round_key) const {
            std::array<std::uint8_t, 8> t{};
            std::array<std::uint8_t, 8> y{};

            for (std::size_t i = 0; i < t.size(); ++i) {
                const auto x = static_cast<std::uint8_t>(block[i] ^ round_key[i]);
                const auto sbox_type = C_Consts::SBOX_order[i];
                t[i] = SBOX_value(sbox_type, x);
            }

            y[0] = t[0] ^ t[2] ^ t[3] ^ t[5] ^ t[6] ^ t[7];
            y[1] = t[0] ^ t[1] ^ t[3] ^ t[4] ^ t[6] ^ t[7];
            y[2] = t[0] ^ t[1] ^ t[2] ^ t[4] ^ t[5] ^ t[7];
            y[3] = t[1] ^ t[2] ^ t[3] ^ t[4] ^ t[5] ^ t[6];
            y[4] = t[0] ^ t[1] ^ t[5] ^ t[6] ^ t[7];
            y[5] = t[1] ^ t[2] ^ t[4] ^ t[6] ^ t[7];
            y[6] = t[2] ^ t[3] ^ t[4] ^ t[5] ^ t[7];
            y[7] = t[0] ^ t[3] ^ t[4] ^ t[5] ^ t[6];
            return y;
        }
    };

    struct Generator_for_round_keys128 {
        constexpr static std::size_t round_key_len = 64;
        constexpr static std::size_t round_keys_count = 4;
        constexpr static std::size_t key_len = 64;

        std::array<std::array<std::uint8_t, round_key_len / 8>, round_keys_count>
        generate_round_keys(const std::array<std::uint8_t, key_len / 8>&) const {
            return {C_Consts::sigmas[0], C_Consts::sigmas[1],
                    C_Consts::sigmas[2], C_Consts::sigmas[3]};
        }
    };

    struct Generator_for_round_keys192256 {
        constexpr static std::size_t round_key_len = 64;
        constexpr static std::size_t round_keys_count = 6;
        constexpr static std::size_t key_len = 64;

        std::array<std::array<std::uint8_t, round_key_len / 8>, round_keys_count>
        generate_round_keys(const std::array<std::uint8_t, key_len / 8>&) const {
            return {C_Consts::sigmas[0], C_Consts::sigmas[1],
                    C_Consts::sigmas[2], C_Consts::sigmas[3],
                    C_Consts::sigmas[4], C_Consts::sigmas[5]};
        }
    };

    template<class T, class U, std::size_t rounds_count>
    class CamelliaFeistelNet {
    private:
        std::array<std::array<std::uint8_t, T::round_key_len / 8>,
                   T::round_keys_count> round_keys{};

        static constexpr std::size_t key_whitening_offset = 0;
        static constexpr std::size_t rounds_offset = 2;
        static constexpr std::size_t fl_keys_offset = rounds_offset + rounds_count;
        static constexpr std::size_t output_whitening_offset =
            fl_keys_offset + 2 * (rounds_count / 6);

        std::uint64_t round_function(std::uint64_t input, std::size_t key_index) const {
            std::array<std::uint8_t, U::input_len / 8> input_bytes{};
            std::array<std::uint8_t, T::round_key_len / 8> key_bytes{};
            Detail::store_be64(input, input_bytes.data());
            key_bytes = round_keys[key_index];
            const auto result = cipher.transform(input_bytes, key_bytes);
            return Detail::load_be64(result.data());
        }

        std::uint64_t apply_fl(std::uint64_t input, std::size_t key_index) const {
            const auto key = Detail::load_be64(round_keys[key_index].data());
            return Detail::fl(input, key);
        }

        std::uint64_t apply_fl_inv(std::uint64_t input, std::size_t key_index) const {
            const auto key = Detail::load_be64(round_keys[key_index].data());
            return Detail::fl_inv(input, key);
        }

    protected:
        T generator;
        U cipher;

    public:
        static constexpr std::size_t key_len = T::key_len;
        static constexpr std::size_t input_len = 128;
        static constexpr std::size_t output_len = 128;
        static constexpr std::size_t round_key_len = T::round_key_len;
        static constexpr std::size_t round_keys_count = T::round_keys_count;
        static constexpr std::size_t rounds = rounds_count;

        CamelliaFeistelNet(const T& generator_ = T{}, const U& cipher_ = U{})
            : generator(generator_), cipher(cipher_) {}

        void generate_round_keys(const std::array<std::uint8_t, key_len / 8>& key) {
            round_keys = generator.generate_round_keys(key);
        }

        std::array<std::uint8_t, output_len / 8> encrypt(
            const std::array<std::uint8_t, input_len / 8>& block) const
            requires (rounds_count == 18 || rounds_count == 24) {
            auto left = Detail::load_be64(block.data());
            auto right = Detail::load_be64(block.data() + 8);

            left ^= Detail::load_be64(round_keys[key_whitening_offset].data());
            right ^= Detail::load_be64(round_keys[key_whitening_offset + 1].data());

            std::size_t fl_layer = 0;
            for (std::size_t round = 0; round < rounds_count; ++round) {
                const auto f = round_function(
                    (round % 2 == 0) ? left : right, rounds_offset + round);
                if (round % 2 == 0) {
                    right ^= f;
                } else {
                    left ^= f;
                }

                if ((round + 1) % 6 == 0 && round + 1 < rounds_count) {
                    left = apply_fl(left, fl_keys_offset + fl_layer * 2);
                    right = apply_fl_inv(right, fl_keys_offset + fl_layer * 2 + 1);
                    ++fl_layer;
                }
            }

            right ^= Detail::load_be64(round_keys[output_whitening_offset].data());
            left ^= Detail::load_be64(round_keys[output_whitening_offset + 1].data());

            std::array<std::uint8_t, output_len / 8> result{};
            Detail::store_be64(right, result.data());
            Detail::store_be64(left, result.data() + 8);
            return result;
        }

        std::array<std::uint8_t, input_len / 8> decrypt(
            const std::array<std::uint8_t, output_len / 8>& block) const
            requires (rounds_count == 18 || rounds_count == 24) {
            auto right = Detail::load_be64(block.data());
            auto left = Detail::load_be64(block.data() + 8);

            right ^= Detail::load_be64(round_keys[output_whitening_offset].data());
            left ^= Detail::load_be64(round_keys[output_whitening_offset + 1].data());

            for (std::size_t round = rounds_count; round-- > 0;) {
                const auto f = round_function(
                    (round % 2 == 0) ? left : right, rounds_offset + round);
                if (round % 2 == 0) {
                    right ^= f;
                } else {
                    left ^= f;
                }

                if (round > 0 && round % 6 == 0) {
                    const auto fl_layer = round / 6 - 1;
                    left = apply_fl_inv(left, fl_keys_offset + fl_layer * 2);
                    right = apply_fl(right, fl_keys_offset + fl_layer * 2 + 1);
                }
            }

            left ^= Detail::load_be64(round_keys[key_whitening_offset].data());
            right ^= Detail::load_be64(round_keys[key_whitening_offset + 1].data());

            std::array<std::uint8_t, input_len / 8> result{};
            Detail::store_be64(left, result.data());
            Detail::store_be64(right, result.data() + 8);
            return result;
        }

        std::array<std::uint8_t, 16> derive_key_material(
            const std::array<std::uint8_t, 16>& initial,
            const std::array<std::uint8_t, 16>& xor_key) const {
            auto left = Detail::load_be64(initial.data());
            auto right = Detail::load_be64(initial.data() + 8);
            right ^= round_function(left, 0);
            left ^= round_function(right, 1);
            left ^= Detail::load_be64(xor_key.data());
            right ^= Detail::load_be64(xor_key.data() + 8);
            right ^= round_function(left, 2);
            left ^= round_function(right, 3);

            std::array<std::uint8_t, 16> result{};
            Detail::store_be64(left, result.data());
            Detail::store_be64(right, result.data() + 8);
            return result;
        }

        std::array<std::uint8_t, 16> derive_extra_key_material(
            const std::array<std::uint8_t, 16>& initial) const {
            auto left = Detail::load_be64(initial.data());
            auto right = Detail::load_be64(initial.data() + 8);
            right ^= round_function(left, 4);
            left ^= round_function(right, 5);

            std::array<std::uint8_t, 16> result{};
            Detail::store_be64(left, result.data());
            Detail::store_be64(right, result.data() + 8);
            return result;
        }
    };

    template<std::size_t KeyLen, std::size_t RoundsCount>
    struct Camilla_generator_base {
        static_assert(KeyLen == 128 || KeyLen == 192 || KeyLen == 256);
        static_assert(RoundsCount == 18 || RoundsCount == 24);

        constexpr static std::size_t round_key_len = 64;
        constexpr static std::size_t rounds_count = RoundsCount;
        constexpr static std::size_t key_len = KeyLen;
        constexpr static std::size_t round_keys_count =
            2 + RoundsCount + 2 * (RoundsCount / 6) + 2;
        using helper_generator = Generator_for_round_keys192256;
        using helper_network =
            CamelliaFeistelNet<helper_generator, Camilla_Encryption, 6>;

        std::array<std::array<std::uint8_t, round_key_len / 8>, round_keys_count>
        generate_round_keys(const std::array<std::uint8_t, key_len / 8>& key) const {
            auto [kl, kr] = camellia_keys_div(key);

            helper_network helper{};
            std::array<std::uint8_t, helper_generator::key_len / 8> helper_key{};
            helper.generate_round_keys(helper_key);

            const auto ka = helper.derive_key_material(
                Detail::xor128(kl, kr), kl);
            Detail::Block128 kb{};
            if constexpr (KeyLen != 128) {
                kb = helper.derive_extra_key_material(Detail::xor128(ka, kr));
            }

            std::array<std::array<std::uint8_t, 8>, RoundsCount> round_subkeys{};
            std::array<std::array<std::uint8_t, 8>, 2 * (RoundsCount / 6)> fl_subkeys{};
            std::array<std::uint8_t, 8> whitening_in_left{};
            std::array<std::uint8_t, 8> whitening_in_right{};
            std::array<std::uint8_t, 8> whitening_out_left{};
            std::array<std::uint8_t, 8> whitening_out_right{};
            std::size_t round_index = 0;
            std::size_t fl_index = 0;

            const auto append_pair = [](const Detail::Block128& value,
                                        unsigned int rotation,
                                        std::array<std::uint8_t, 8>& first,
                                        std::array<std::uint8_t, 8>& second) {
                const auto rotated = Detail::rotate_left128(value, rotation);
                std::copy_n(rotated.begin(), 8, first.begin());
                std::copy_n(rotated.begin() + 8, 8, second.begin());
            };
            const auto add_round_pair = [&](const Detail::Block128& value,
                                            unsigned int rotation) {
                append_pair(value, rotation, round_subkeys[round_index],
                            round_subkeys[round_index + 1]);
                round_index += 2;
            };
            const auto add_fl_pair = [&](const Detail::Block128& value,
                                         unsigned int rotation) {
                append_pair(value, rotation, fl_subkeys[fl_index],
                            fl_subkeys[fl_index + 1]);
                fl_index += 2;
            };

            append_pair(kl, 0, whitening_in_left, whitening_in_right);
            if constexpr (KeyLen == 128) {
                add_round_pair(ka, 0);
                add_round_pair(kl, 15);
                add_round_pair(ka, 15);
                add_fl_pair(ka, 30);
                add_round_pair(kl, 45);
                const auto ka45 = Detail::rotate_left128(ka, 45);
                const auto kl60 = Detail::rotate_left128(kl, 60);
                std::copy_n(ka45.begin(), 8, round_subkeys[round_index++].begin());
                std::copy_n(kl60.begin() + 8, 8, round_subkeys[round_index++].begin());
                add_round_pair(ka, 60);
                add_fl_pair(kl, 77);
                add_round_pair(kl, 94);
                add_round_pair(ka, 94);
                add_round_pair(kl, 111);
                append_pair(ka, 111, whitening_out_left, whitening_out_right);
            } else {
                add_round_pair(kb, 0);
                add_round_pair(kr, 15);
                add_round_pair(ka, 15);
                add_fl_pair(kr, 30);
                add_round_pair(kb, 30);
                add_round_pair(kl, 45);
                add_round_pair(ka, 45);
                add_fl_pair(kl, 60);
                add_round_pair(kr, 60);
                add_round_pair(kb, 60);
                add_round_pair(kl, 77);
                add_fl_pair(ka, 77);
                add_round_pair(kr, 94);
                add_round_pair(ka, 94);
                add_round_pair(kl, 111);
                append_pair(kb, 111, whitening_out_left, whitening_out_right);
            }

            std::array<std::array<std::uint8_t, 8>, round_keys_count> result{};
            std::size_t output_index = 0;
            result[output_index++] = whitening_in_left;
            result[output_index++] = whitening_in_right;
            for (const auto& subkey : round_subkeys) {
                result[output_index++] = subkey;
            }
            for (const auto& subkey : fl_subkeys) {
                result[output_index++] = subkey;
            }
            result[output_index++] = whitening_out_left;
            result[output_index] = whitening_out_right;
            return result;
        }

        std::pair<Detail::Block128, Detail::Block128> camellia_keys_div(
            const std::array<std::uint8_t, key_len / 8>& key) const {
            Detail::Block128 kl{};
            Detail::Block128 kr{};
            std::copy_n(key.begin(), kl.size(), kl.begin());
            if constexpr (KeyLen == 192) {
                std::copy_n(key.begin() + 16, 8, kr.begin());
                for (std::size_t i = 0; i < 8; ++i) {
                    kr[i + 8] = static_cast<std::uint8_t>(~kr[i]);
                }
            } else if constexpr (KeyLen == 256) {
                std::copy_n(key.begin() + 16, 16, kr.begin());
            }
            return {kl, kr};
        }
    };

    struct Camilla_Generator128 : Camilla_generator_base<128, 18> {};
    struct Camilla_Generator192 : Camilla_generator_base<192, 24> {};
    struct Camilla_Generator256 : Camilla_generator_base<256, 24> {};

    using Camilla128 =
        Base::SimmetricEncryption<CamelliaFeistelNet<Camilla_Generator128, Camilla_Encryption, 18>>;
    using Camilla192 =
        Base::SimmetricEncryption<CamelliaFeistelNet<Camilla_Generator192, Camilla_Encryption, 24>>;
    using Camilla256 =
        Base::SimmetricEncryption<CamelliaFeistelNet<Camilla_Generator256, Camilla_Encryption, 24>>;
}
