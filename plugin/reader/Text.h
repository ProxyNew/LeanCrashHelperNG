// Text as the reader needs it: regular expressions (PCRE2), lines, trimming, HTML. All text is valid UTF-8.
#pragma once
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <format>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

using std::format;
using std::optional;
using std::string;
using u64 = uint64_t;
using Strs = std::vector<string>;

struct Match
{
	std::vector<optional<string>> groups;
	size_t                        begin = 0, end = 0;

	explicit operator bool() const { return !groups.empty(); }
	bool     has(size_t i) const { return i < groups.size() && groups[i].has_value(); }
	string   operator[](size_t i) const { return has(i) ? *groups[i] : string(); }
};

class Re
{
public:
	explicit Re(const string& a_pattern);
	Match              search(const string& a_text) const { return run(a_text, 0, 0); }
	Match              match(const string& a_text) const;  // at the start of the text
	Match              full(const string& a_text) const;   // the whole text
	std::vector<Match> all(const string& a_text) const;
	string             sub(const string& a_text, const std::function<string(const Match&)>& a_by) const;

private:
	Match                 run(const string& a_text, size_t a_from, uint32_t a_options) const;
	std::shared_ptr<void> code;
};

const Re& re(const string& a_pattern);  // compiled once per pattern; flags go inside it, as in (?im)
string    quoted(const string& a_text);  // for use inside a pattern

string read_file(const std::filesystem::path& a_path);  // bytes; throws when it cannot be read
string log_text(const std::filesystem::path& a_path);   // UTF-8 with bad bytes replaced, and "\n" line ends
void   write_file(const std::filesystem::path& a_path, const string& a_text, bool a_append = false);  // with "\r\n" line ends
string utf8(const std::filesystem::path& a_path);

Strs   lines(const string& a_text);
Strs   split(const string& a_text, const string& a_by);
string join(const Strs& a_parts, const string& a_by);
string strip(const string& a_text);
string lstrip(const string& a_text);
string rstrip(const string& a_text);
string rstrip(string a_text, char a_char);
string lower(string a_text);
string upper_first(string a_text);
string replaced(const string& a_text, const string& a_what, const string& a_by);
size_t length(const string& a_text);  // in characters
string first_chars(const string& a_text, size_t a_count);
u64    hex(const string& a_text);     // with or without 0x
string escape(const string& a_text);  // for HTML
string untag(const string& a_html);   // HTML to plain text

inline bool has(const string& a_text, const string& a_part) { return a_text.find(a_part) != string::npos; }

template <class T>
bool among(const std::vector<T>& a_all, const T& a_value)
{
	return std::find(a_all.begin(), a_all.end(), a_value) != a_all.end();
}

template <class T>
void add_new(std::vector<T>& a_to, const T& a_value)
{
	if (!among(a_to, a_value)) {
		a_to.push_back(a_value);
	}
}
