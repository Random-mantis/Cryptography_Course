#include <base.h>
#include <cstdint>
#include <array>
#include <exception>
#include <constants.h>
#include <bit>

namespace Camellia{

    namespace C_Consts = Constants::Camellia;

    struct Camilla_Encryption{
        constexpr static std::size_t input_len = 64;
        constexpr static std::size_t output_len = 64;
        constexpr static std::size_t round_key_len = 64;
        std::array<std::uint8_t, output_len / 8> transform(std::array<std::uint8_t, input_len / 8>& block, std::array<std::uint8_t, round_key_len / 8>& round_key);
    };


    struct Generator_for_round_keys128{
        constexpr static std::size_t round_key_len = 64;
        constexpr static std::size_t round_keys_count = 4;
        constexpr static std::size_t key_len = 128;

        std::array<std::array<uint8_t, round_key_len / 8>, round_keys_count> generate_round_keys(std::array<std::uint8_t, key_len / 8> fictive_key = {0, 0, 0, 0, 0, 0, 0, 0}){
            return {C_Consts::sigmas[0], C_Consts::sigmas[1], C_Consts::sigmas[2], C_Consts::sigmas[3]};
        }
    };

    struct Generator_for_round_keys192256{
        constexpr static std::size_t round_key_len = 64;
        constexpr static std::size_t round_keys_count = 6;
        constexpr static std::size_t key_len = 64;

        std::array<std::array<uint8_t, round_key_len / 8>, round_keys_count> generate_round_keys(std::array<std::uint8_t, key_len / 8> fictive_key = {0, 0, 0, 0, 0, 0, 0, 0}){
            return {C_Consts::sigmas[0], C_Consts::sigmas[1], C_Consts::sigmas[2], C_Consts::sigmas[3], C_Consts::sigmas[4], C_Consts::sigmas[5]};
        }
    };

    std::uint8_t SBOX_value(std::size_t SBOX, std::size_t index){
        switch(SBOX){
            case 0: return C_Consts::main_SBOX[index];
            case 1: return std::rotl(C_Consts::main_SBOX[index], 1);
            case 2: return std::rotl(C_Consts::main_SBOX[index], 7);
            case 3: return C_Consts::main_SBOX[std::rotl(index, 1)];
            default: throw std::invalid_argument("Only four SBOXES exist.");
        }
    }

    template<std::size_t len>
    std::pair<std::array<std::uint8_t, len / 2>, std::array<std::uint8_t, len / 2>> cut_on_two(std::array<std::uint8_t, len>& full){
        std::pair<std::array<std::uint8_t, len / 2>, std::array<std::uint8_t, len / 2>> result{};
        std::ranges:copy(full.begin(), full.begin() + len / 2, result.first);
        std::ranges::copy(full.begin() + len / 2, full.end(), result.second);
        return result;
    }

    template<std::size_t len>
    std::array<std::uint8_t, len> Xor(std::array<std::uint8_t, len>& lhs, std::array<std::uint8_t, len>& rhs){
        std::array<std::uint8_t, len> result;
        std::ranges::transform(rhs, lhs, result, [](std::uint8_t _lhs, std::uint8_t _rhs){return _lhs ^ _rhs});
        return result;
    }
    
    struct Camilla_generator_base{
        constexpr static std::size_t round_key_len = 64;
        constexpr static std::size_t round_keys_count = 0;
        constexpr static std::size_t key_len = 0;
        constexpr static std::size_t rounds_count = 0;
        using generator = Generator_for_round_keys128;
        std::array<std::array<std::uint8_t, round_key_len / 8>, round_keys_count> round_keys;
        std::array<std::array<std::uint8_t, round_key_len / 8>, round_keys_count> generate_round_keys(std::array<std::uint8_t, key_len / 8>& key){
            auto [K_left, K_right] = camellia_keys_div(key);
            auto gen = help_generator();
            auto KA = gen.encrypt(K_left);
            auto KB = gen.encrypt(K_right);
        

            
            
        }
        CamelliaFeistelNet<Camilla_Encryption, generator, rounds_count> help_generator(){
            CamelliaFeistelNet<Camilla_Encryption, generator, rounds_count> result{};
            result.generate_round_keys(std::array<std::uint8_t, generator::key_len / 8>{});
            return result;
        }

        
        std::pair<std::array<std::uint8_t, 16>, std::array<std::uint8_t, 16>> camellia_keys_div(std::array<std::uint8_t, key_len / 8>& key);
    };


    struct Camilla_Generator128: Camilla_generator_base{
        constexpr static std::size_t key_len = 128;
        constexpr static std::size_t round_keys_count = 26;
    };

    struct Camilla_Generator192: Camilla_generator_base{
        constexpr static std::size_t key_len = 192;
        constexpr static std::size_t round_keys_count = 34;
    };

    struct Camilla_Generator256: Camilla_generator_base{
        constexpr static std::size_t key_len = 256;
        constexpr static std::size_t round_keys_count = 34;
    };

    template<class T, class U, std::size_t rounds_count>
    class CamelliaFeistelNet{
    private:
        std::array<std::array<std::uint8_t, T::round_key_len / 8>, T::round_keys_count> round_keys;
    protected:
        T generator;
        U cipher;

    public:
        const static size_t key_len = T::key_len;
        const static size_t input_len = 2 * U::input_len;
        const static size_t output_len = 2 * U::output_len;
        const static size_t round_key_len =  T::round_key_len;
        const static size_t round_keys_count = T::round_keys_count;

        CamelliaFeistelNet(const T& generator_ = T{}, const U& cipher_ = U{}): generator(generator_), cipher(cipher_) {}

        void generate_round_keys(const std::array<std::uint8_t, key_len / 8>& key);
        std::array<std::uint8_t, output_len / 8> encrypt(const std::array<std::uint8_t, input_len / 8>& block);
        std::array<std::uint8_t, input_len / 8> decrypt(const std::array<std::uint8_t, output_len / 8>& block);
    };

    using Camilla128 = Base::SimmetricEncryption<CamelliaFeistelNet<Camilla_Generator128, Camilla_Encryption, 18>>;
    using Camilla192 = Base::SimmetricEncryption<CamelliaFeistelNet<Camilla_Generator192, Camilla_Encryption, 24>>;
    using Camilla256 = Base::SimmetricEncryption<CamelliaFeistelNet<Camilla_Generator256, Camilla_Encryption, 24>>;

}