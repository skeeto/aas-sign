// libFuzzer harness for parse_file_list(): the `--files-from` list
// parser, including BOM detection and the UTF-16 to UTF-8 transcoder.

#include "filelist.hpp"

#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    try {
        auto files = parse_file_list(
            std::string(reinterpret_cast<const char *>(data), size));
        for (const auto &f : files)
            if (f.empty() || f.find('\0') != std::string::npos)
                __builtin_trap();
    } catch (const std::exception &) {
        // Expected rejection path for malformed input.
    }
    return 0;
}
