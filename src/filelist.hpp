#pragma once

#include <string>
#include <vector>

// Parse the contents of a `--files-from` list: one path per line.
//
// Encoding is chosen by byte order mark, since Windows PowerShell
// writes lists with one: UTF-8 with or without a BOM, and UTF-16LE or
// UTF-16BE with a BOM, which is transcoded to UTF-8.  Lines may end in
// LF or CRLF, empty lines are skipped, and all other whitespace is
// kept, since it can be part of a file name.
//
// Throws std::runtime_error, naming the line, on malformed UTF-16 or
// on a NUL byte in a line: a path cannot contain one, and a NUL most
// likely means UTF-16 without a BOM, which would otherwise be read as
// paths cut short at their first character.
std::vector<std::string> parse_file_list(const std::string &text);
