#include "filelist.hpp"

#include <cstddef>
#include <cstdint>
#include <stdexcept>

static void append_utf8(std::string &out, uint32_t cp)
{
    if (cp < 0x80) {
        out += char(cp);
    } else if (cp < 0x800) {
        out += char(0xc0 | (cp >> 6));
        out += char(0x80 | (cp & 0x3f));
    } else if (cp < 0x10000) {
        out += char(0xe0 | (cp >> 12));
        out += char(0x80 | ((cp >> 6) & 0x3f));
        out += char(0x80 | (cp & 0x3f));
    } else {
        out += char(0xf0 | (cp >> 18));
        out += char(0x80 | ((cp >> 12) & 0x3f));
        out += char(0x80 | ((cp >> 6) & 0x3f));
        out += char(0x80 | (cp & 0x3f));
    }
}

// Transcode UTF-16 starting at `pos` (just past the BOM) to UTF-8.
// Errors name the line so they read like the rest of the parser's.
static std::string utf16_to_utf8(const std::string &text, size_t pos,
                                 bool big_endian)
{
    if ((text.size() - pos) % 2)
        throw std::runtime_error("UTF-16 list has an odd number of bytes");

    auto unit = [&](size_t i) -> uint32_t {
        uint32_t a = uint8_t(text[i]);
        uint32_t b = uint8_t(text[i + 1]);
        return big_endian ? (a << 8 | b) : (b << 8 | a);
    };

    std::string out;
    out.reserve((text.size() - pos) / 2);
    size_t line = 1;
    for (size_t i = pos; i < text.size(); i += 2) {
        uint32_t cp = unit(i);
        if (cp >= 0xd800 && cp <= 0xdbff) {
            if (i + 2 >= text.size())
                throw std::runtime_error("line " + std::to_string(line) +
                                         ": unpaired UTF-16 surrogate");
            uint32_t lo = unit(i + 2);
            if (lo < 0xdc00 || lo > 0xdfff)
                throw std::runtime_error("line " + std::to_string(line) +
                                         ": unpaired UTF-16 surrogate");
            cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
            i += 2;
        } else if (cp >= 0xdc00 && cp <= 0xdfff) {
            throw std::runtime_error("line " + std::to_string(line) +
                                     ": unpaired UTF-16 surrogate");
        }
        if (cp == '\n')
            line++;
        append_utf8(out, cp);
    }
    return out;
}

std::vector<std::string> parse_file_list(const std::string &text)
{
    std::string decoded;
    const std::string *src = &text;
    size_t start = 0;
    bool had_bom = true;
    if (text.compare(0, 3, "\xef\xbb\xbf") == 0) {
        start = 3;
    } else if (text.compare(0, 2, "\xff\xfe") == 0) {
        decoded = utf16_to_utf8(text, 2, false);
        src = &decoded;
    } else if (text.compare(0, 2, "\xfe\xff") == 0) {
        decoded = utf16_to_utf8(text, 2, true);
        src = &decoded;
    } else {
        had_bom = false;
    }

    std::vector<std::string> files;
    size_t line = 0;
    while (start < src->size()) {
        line++;
        size_t end = src->find('\n', start);
        if (end == std::string::npos)
            end = src->size();
        std::string path = src->substr(start, end - start);
        start = end + 1;
        if (!path.empty() && path.back() == '\r')
            path.pop_back();
        if (path.find('\0') != std::string::npos) {
            std::string msg = "line " + std::to_string(line) +
                              ": path contains a NUL byte";
            if (!had_bom)
                msg += " (a UTF-16 list needs a byte order mark)";
            throw std::runtime_error(msg);
        }
        if (!path.empty())
            files.push_back(std::move(path));
    }
    return files;
}
