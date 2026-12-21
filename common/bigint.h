#pragma once
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>
#include <algorithm>

namespace BigInt {

    inline std::string bytes_to_decimal(const std::vector<std::uint8_t>& bytes) {
        std::vector<std::uint8_t> num(bytes);
        std::string digits;
        while (std::any_of(num.begin(), num.end(), [](std::uint8_t b){ return b != 0; })) {
            unsigned rem = 0;
            for (auto& b : num) {
                unsigned cur = (rem << 8) | b;
                b = static_cast<std::uint8_t>(cur / 10);
                rem = cur % 10;
            }
            digits.push_back(static_cast<char>('0' + rem));
        }
        if (digits.empty()) digits = "0";
        std::reverse(digits.begin(), digits.end());
        return digits;
    }

    inline std::vector<std::uint8_t> decimal_to_bytes(const std::string& dec, std::size_t width) {
        std::vector<std::uint8_t> out(width, 0);
        for (char c : dec) {
            if (c < '0' || c > '9') throw std::invalid_argument("некорректное десятичное число");
            unsigned carry = static_cast<unsigned>(c - '0');
            for (std::size_t i = width; i-- > 0;) {
                unsigned cur = out[i] * 10u + carry;
                out[i] = static_cast<std::uint8_t>(cur & 0xFF);
                carry = cur >> 8;
            }
            if (carry) throw std::overflow_error("число не помещается в ключ");
        }
        return out;
    }
}
