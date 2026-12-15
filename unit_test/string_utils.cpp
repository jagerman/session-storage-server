#include <oxenss/utils/string_utils.hpp>

#include <catch2/catch_test_macros.hpp>

using namespace std::literals;
using oxenss::util::escaped;

TEST_CASE("escaped strings", "[utils]") {
    auto esc = [](std::string_view s) { return fmt::format("{}", escaped{s}); };

    CHECK(esc("") == "");
    CHECK(esc(R"({"method": "info", "params": {}})") == R"({"method": "info", "params": {}})");
    CHECK(esc(" ~") == " ~");
    CHECK(esc("\x1f\x7f\x80\xff"sv) == R"(\x1f\x7f\x80\xff)");
    CHECK(esc("a\0b\nc\td"sv) == R"(a\x00b\x0ac\x09d)");
    CHECK(esc(R"(back\slash)") == R"(back\\slash)");
    CHECK(esc(R"(\x41)") == R"(\\x41)");
    CHECK(esc("\xc3\xa9"sv) == R"(\xc3\xa9)");

    CHECK(fmt::format("[{:s}]", escaped{"a\x01"sv}) == R"([a\x01])");
}

TEST_CASE("escaped strings with a length limit", "[utils]") {
    auto esc = [](std::string_view s, int max) {
        return fmt::format(fmt::runtime("{:" + std::to_string(max) + "s}"), escaped{s});
    };

    // Output that fits, including exactly, is not cut.
    CHECK(esc("abc", 4) == "abc");
    CHECK(esc("abcd", 4) == "abcd");
    CHECK(esc("a\x01", 5) == R"(a\x01)");

    // Longer output keeps one less than the limit and ends with the ellipsis.
    CHECK(esc("abcde", 4) == "abc…");
    CHECK(esc("abcdefghijklmnop", 4) == "abc…");
    CHECK(fmt::format("{:4s}", escaped{"abcde"}) == "abc…");

    // The limit counts output, so escapes use it up faster than plain bytes.
    CHECK(esc("\x01\x02\x03", 9) == R"(\x01\x02…)");
    CHECK(esc("\x01\x02", 8) == R"(\x01\x02)");

    // An escape that overshoots the limit is cut, even when it was the last input byte.
    CHECK(esc("ab\x01", 4) == R"(ab\…)");
    CHECK(esc("ab\\", 3) == R"(ab…)");
    CHECK(esc("ab\\", 4) == R"(ab\\)");
    CHECK(esc("ab\x01", 6) == R"(ab\x01)");
    CHECK(esc("ab\x01z", 6) == R"(ab\x0…)");
    CHECK(esc("ab\x01z", 7) == R"(ab\x01z)");

    // A limit of 1 leaves room only for the ellipsis.
    CHECK(esc("a", 1) == "a");
    CHECK(esc("ab", 1) == "…");
}

TEST_CASE("escaped string format errors", "[utils]") {
    auto fmt_with = [](std::string spec) {
        return fmt::format(fmt::runtime("{:" + spec + "}"), escaped{"abc"});
    };
    CHECK_THROWS_AS(fmt_with("0s"), fmt::format_error);
    CHECK_THROWS_AS(fmt_with("12"), fmt::format_error);
    CHECK_THROWS_AS(fmt_with("x"), fmt::format_error);
    CHECK_THROWS_AS(fmt_with("12sx"), fmt::format_error);
    CHECK_THROWS_AS(fmt_with("99999999999s"), fmt::format_error);
}

TEST_CASE("case-insensitive ordering", "[utils]") {
    using oxenss::util::string_iless;

    CHECK(string_iless("abc", "abd"));
    CHECK(string_iless("ABC", "abd"));
    CHECK(string_iless("abc", "ABD"));
    CHECK_FALSE(string_iless("Content-Type", "content-type"));
    CHECK_FALSE(string_iless("content-type", "Content-Type"));
    CHECK(string_iless("Content", "content-type"));
    CHECK_FALSE(string_iless("content-type", "Content"));
    CHECK(string_iless("", "a"));
    CHECK_FALSE(string_iless("", ""));
}
