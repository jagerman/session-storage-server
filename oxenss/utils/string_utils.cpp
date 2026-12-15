#include "string_utils.hpp"
#include <fmt/format.h>
#include <oxenc/hex.h>
#include <array>
#include <cassert>
#include <iterator>

namespace oxenss::util {

using namespace std::literals;

std::vector<std::string_view> split(std::string_view str, const std::string_view delim, bool trim) {
    std::vector<std::string_view> results;
    // Special case for empty delimiter: splits on each character boundary:
    if (delim.empty()) {
        results.reserve(str.size());
        for (size_t i = 0; i < str.size(); i++)
            results.emplace_back(str.data() + i, 1);
        return results;
    }

    for (size_t pos = str.find(delim); pos != std::string_view::npos; pos = str.find(delim)) {
        if (!trim || !results.empty() || pos > 0)
            results.push_back(str.substr(0, pos));
        str.remove_prefix(pos + delim.size());
    }
    if (!trim || str.size())
        results.push_back(str);
    else
        while (!results.empty() && results.back().empty())
            results.pop_back();
    return results;
}

std::vector<std::string_view> split_any(
        std::string_view str, const std::string_view delims, bool trim) {
    if (delims.empty())
        return split(str, delims, trim);
    std::vector<std::string_view> results;
    for (size_t pos = str.find_first_of(delims); pos != std::string_view::npos;
         pos = str.find_first_of(delims)) {
        if (!trim || !results.empty() || pos > 0)
            results.push_back(str.substr(0, pos));
        size_t until = str.find_first_not_of(delims, pos + 1);
        if (until == std::string_view::npos)
            str.remove_prefix(str.size());
        else
            str.remove_prefix(until);
    }
    if (!trim || str.size())
        results.push_back(str);
    else
        while (!results.empty() && results.back().empty())
            results.pop_back();
    return results;
}

void trim(std::string_view& s) {
    constexpr auto simple_whitespace = " \t\r\n"sv;
    auto pos = s.find_first_not_of(simple_whitespace);
    if (pos == std::string_view::npos) {  // whole string is whitespace
        s.remove_prefix(s.size());
        return;
    }
    s.remove_prefix(pos);
    pos = s.find_last_not_of(simple_whitespace);
    assert(pos != std::string_view::npos);
    s.remove_suffix(s.size() - (pos + 1));
}

std::string lowercase_ascii_string(std::string_view src) {
    std::string result;
    result.reserve(src.size());
    for (char ch : src)
        result += ch >= 'A' && ch <= 'Z' ? ch + ('a' - 'A') : ch;
    return result;
}

namespace {
    // Returns the length of one byte's escaped form.
    int escaped_width(unsigned char byte) {
        return byte == '\\' ? 2 : byte >= 0x20 && byte <= 0x7e ? 1 : 4;
    }

    // Writes the escaped form of one byte into `buf`, which needs room for 4 characters, and
    // returns its length.
    int escape_byte(unsigned char byte, char* buf) {
        if (byte == '\\') {
            buf[0] = buf[1] = '\\';
            return 2;
        }
        if (byte >= 0x20 && byte <= 0x7e) {
            buf[0] = static_cast<char>(byte);
            return 1;
        }
        buf[0] = '\\';
        buf[1] = 'x';
        oxenc::to_hex(&byte, &byte + 1, buf + 2);
        return 4;
    }
}  // namespace

fmt::format_context::iterator detail::escape_to(
        fmt::format_context::iterator out, std::string_view str, int max_length) {
    assert(max_length >= 1);

    char buf[4];
    int written = 0;
    for (size_t i = 0; i < str.size(); i++) {
        int n = escape_byte(str[i], buf);
        // Output that stays within the first max_length - 1 characters is written whether or not
        // the result ends up truncated.
        if (written + n < max_length) {
            out = std::copy_n(buf, n, out);
            written += n;
            continue;
        }

        // This byte reaches or passes the limit, so whether to truncate depends on whether the
        // rest of the input fits exactly.  At most a few more bytes can fit, so this only looks a
        // few bytes ahead.
        int total = written;
        for (size_t j = i; j < str.size() && total <= max_length; j++)
            total += escaped_width(str[j]);
        if (total <= max_length) {
            for (; i < str.size(); i++)
                out = std::copy_n(buf, escape_byte(str[i], buf), out);
            return out;
        }

        out = std::copy_n(buf, max_length - 1 - written, out);
        constexpr std::string_view ellipsis{"…"};
        return std::copy(ellipsis.begin(), ellipsis.end(), out);
    }
    return out;
}

std::string short_duration(std::chrono::duration<double> dur) {
    if (dur >= 36h)
        return fmt::format("{:.1f}d", dur / 24h);
    if (dur >= 90min)
        return fmt::format("{:.1f}h", dur / 1h);
    if (dur >= 90s)
        return fmt::format("{:.1f}min", dur / 1min);
    if (dur >= 1s)
        return fmt::format("{:.1f}s", dur / 1s);

    if (dur >= 100ms)
        return fmt::format("{:.0f}ms", dur / 1ms);
    if (dur >= 1ms)
        return fmt::format("{:.1f}ms", dur / 1ms);
    if (dur >= 100us)
        return fmt::format("{:.0f}µs", dur / 1us);
    if (dur >= 1us)
        return fmt::format("{:.1f}µs", dur / 1us);
    if (dur >= 1ns)
        return fmt::format("{:.0f}ns", dur / 1ns);
    return "0s";
}

std::string friendly_duration(std::chrono::nanoseconds dur) {
    std::string friendly;
    auto append = std::back_inserter(friendly);
    bool some = false;
    if (dur >= 24h) {
        fmt::format_to(append, "{}d", dur / 24h);
        dur %= 24h;
        some = true;
    }
    if (dur >= 1h || some) {
        fmt::format_to(append, "{}h", dur / 1h);
        dur %= 1h;
        some = true;
    }
    if (dur >= 1min || some) {
        fmt::format_to(append, "{}m", dur / 1min);
        dur %= 1min;
        some = true;
    }
    if (some || dur % 1s == 0ns) {
        // If we have >= minutes or its an integer number of seconds then don't bother with
        // fractional seconds
        fmt::format_to(append, "{}s", dur / 1s);
    } else {
        double seconds = std::chrono::duration<double>(dur).count();
        if (dur >= 1s)
            fmt::format_to(append, "{:.3f}s", seconds);
        else if (dur >= 1ms)
            fmt::format_to(append, "{:.3f}ms", seconds * 1000);
        else if (dur >= 1us)
            fmt::format_to(append, "{:.3f}µs", seconds * 1'000'000);
        else
            fmt::format_to(append, "{:.0f}ns", seconds * 1'000'000'000);
    }
    return friendly;
}

std::string get_human_readable_bytes(uint64_t bytes) {
    if (bytes < 1000)
        return fmt::format("{} B", bytes);
    constexpr std::array prefixes{'k', 'M', 'G', 'T'};
    double b = bytes;
    for (const auto& prefix : prefixes) {
        b /= 1000.;
        if (b < 1000.)
            return fmt::format("{:.{}f} {}B", b, b < 10. ? 2 : b < 100. ? 1 : 0, prefix);
    }
    return fmt::format("{:.0f} {}B", b, prefixes.back());
}

}  // namespace oxenss::util
