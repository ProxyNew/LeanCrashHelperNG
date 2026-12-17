#include "Text.h"

#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>

#include <fstream>
#include <sstream>

Re::Re(const string& a_pattern)
{
	int        error = 0;
	PCRE2_SIZE at = 0;
	const auto context = pcre2_compile_context_create(nullptr);
	pcre2_set_newline(context, PCRE2_NEWLINE_LF);
	const auto made = pcre2_compile(reinterpret_cast<PCRE2_SPTR>(a_pattern.data()), a_pattern.size(),
		PCRE2_UTF | PCRE2_UCP | PCRE2_NO_UTF_CHECK | PCRE2_ALT_CIRCUMFLEX, &error, &at, context);
	pcre2_compile_context_free(context);
	if (!made) {
		throw std::runtime_error(format("bad pattern at {}: {}", at, a_pattern));
	}
	pcre2_jit_compile(made, PCRE2_JIT_COMPLETE);
	code = std::shared_ptr<void>(made, [](void* p) { pcre2_code_free(static_cast<pcre2_code*>(p)); });
}

Match Re::run(const string& a_text, size_t a_from, uint32_t a_options) const
{
	Match      out;
	const auto made = static_cast<pcre2_code*>(code.get());
	const auto data = std::shared_ptr<pcre2_match_data>(pcre2_match_data_create_from_pattern(made, nullptr), pcre2_match_data_free);
	const int  n = pcre2_match(made, reinterpret_cast<PCRE2_SPTR>(a_text.data()), a_text.size(), a_from, a_options | PCRE2_NO_UTF_CHECK, data.get(), nullptr);
	if (n == PCRE2_ERROR_NOMATCH) {
		return out;
	}
	if (n < 0) {
		throw std::runtime_error(format("the text search failed ({})", n));
	}
	const auto at = pcre2_get_ovector_pointer(data.get());
	for (uint32_t i = 0; i < pcre2_get_ovector_count(data.get()); i++) {
		out.groups.push_back(at[2 * i] == PCRE2_UNSET ? optional<string>() : a_text.substr(at[2 * i], at[2 * i + 1] - at[2 * i]));
	}
	out.begin = at[0];
	out.end = at[1];
	return out;
}

Match Re::match(const string& a_text) const { return run(a_text, 0, PCRE2_ANCHORED); }
Match Re::full(const string& a_text) const { return run(a_text, 0, PCRE2_ANCHORED | PCRE2_ENDANCHORED); }

std::vector<Match> Re::all(const string& a_text) const  // no pattern here matches an empty text
{
	std::vector<Match> out;
	for (size_t at = 0; at <= a_text.size(); at = out.back().end) {
		auto m = run(a_text, at, 0);
		if (!m) {
			break;
		}
		out.push_back(std::move(m));
	}
	return out;
}

string Re::sub(const string& a_text, const std::function<string(const Match&)>& a_by) const
{
	string out;
	size_t at = 0;
	for (const auto& m : all(a_text)) {
		out += a_text.substr(at, m.begin - at) + a_by(m);
		at = m.end;
	}
	return out + a_text.substr(at);
}

const Re& re(const string& a_pattern)
{
	static std::unordered_map<string, Re> made;
	const auto                            found = made.find(a_pattern);
	return found != made.end() ? found->second : made.emplace(a_pattern, Re(a_pattern)).first->second;
}

string quoted(const string& a_text)
{
	string out;
	for (const char c : a_text) {
		if (static_cast<unsigned char>(c) < 0x80 && !isalnum(static_cast<unsigned char>(c)) && c != '_') {
			out += '\\';
		}
		out += c;
	}
	return out;
}

string read_file(const std::filesystem::path& a_path)
{
	std::ifstream in(a_path, std::ios::binary);
	if (!in) {
		throw std::runtime_error("cannot read " + utf8(a_path));
	}
	std::ostringstream out;
	out << in.rdbuf();
	return out.str();
}

string log_text(const std::filesystem::path& a_path)
{
	const string in = read_file(a_path);
	string       out;
	out.reserve(in.size());
	const auto byte = [&](size_t i) { return i < in.size() ? static_cast<unsigned char>(in[i]) : 0u; };
	for (size_t i = 0; i < in.size();) {
		const unsigned c = byte(i);
		if (c == '\r') {
			out += '\n';
			i += byte(i + 1) == '\n' ? 2 : 1;
			continue;
		}
		if (c < 0x80) {
			out += in[i++];
			continue;
		}
		const size_t   n = c >= 0xC2 && c < 0xE0 ? 2 : c >= 0xE0 && c < 0xF0 ? 3 : c >= 0xF0 && c < 0xF5 ? 4 : 1;
		const unsigned low = c == 0xE0 ? 0xA0 : c == 0xF0 ? 0x90 : 0x80, high = c == 0xED ? 0x9F : c == 0xF4 ? 0x8F : 0xBF;
		size_t         good = 1;
		while (good < n && byte(i + good) >= (good == 1 ? low : 0x80) && byte(i + good) <= (good == 1 ? high : 0xBF)) {
			good++;
		}
		out += n > 1 && good == n ? in.substr(i, n) : "\xEF\xBF\xBD";
		i += good;
	}
	return out;
}

void write_file(const std::filesystem::path& a_path, const string& a_text, bool a_append)
{
	std::ofstream out(a_path, std::ios::binary | (a_append ? std::ios::app : std::ios::trunc));
	out << replaced(a_text, "\n", "\r\n");
	if (!out.flush()) {
		throw std::runtime_error("cannot write " + utf8(a_path));
	}
}

string utf8(const std::filesystem::path& a_path)
{
	const auto s = a_path.u8string();
	return string(s.begin(), s.end());
}

// How many bytes of white space start at i
static size_t space(const string& s, size_t i)
{
	const unsigned char c = s[i];
	return c == ' ' || c >= 9 && c <= 13 || c >= 28 && c <= 31 ? 1 : s.compare(i, 2, "\xC2\xA0") == 0 ? 2 : 0;
}

Strs lines(const string& a_text)
{
	auto out = split(a_text, "\n");
	if (out.back().empty()) {
		out.pop_back();
	}
	return out;
}

Strs split(const string& a_text, const string& a_by)
{
	Strs   out;
	size_t from = 0;
	for (size_t at; (at = a_text.find(a_by, from)) != string::npos; from = at + a_by.size()) {
		out.push_back(a_text.substr(from, at - from));
	}
	out.push_back(a_text.substr(from));
	return out;
}

string join(const Strs& a_parts, const string& a_by)
{
	string out;
	for (size_t i = 0; i < a_parts.size(); i++) {
		out += (i ? a_by : "") + a_parts[i];
	}
	return out;
}

string lstrip(const string& a_text)
{
	size_t i = 0;
	while (i < a_text.size() && space(a_text, i)) {
		i += space(a_text, i);
	}
	return a_text.substr(i);
}

string rstrip(const string& a_text)
{
	size_t end = 0;
	for (size_t i = 0; i < a_text.size();) {
		const size_t n = space(a_text, i);
		i += n ? n : 1;
		end = n ? end : i;
	}
	return a_text.substr(0, end);
}

string strip(const string& a_text) { return lstrip(rstrip(a_text)); }

string rstrip(string a_text, char a_char)
{
	a_text.resize(a_text.find_last_not_of(a_char) + 1);
	return a_text;
}

string lower(string a_text)
{
	for (char& c : a_text) {
		c = c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c;
	}
	return a_text;
}

string upper_first(string a_text)
{
	if (!a_text.empty() && a_text[0] >= 'a' && a_text[0] <= 'z') {
		a_text[0] -= 32;
	}
	return a_text;
}

string replaced(const string& a_text, const string& a_what, const string& a_by) { return join(split(a_text, a_what), a_by); }

size_t length(const string& a_text)
{
	return std::count_if(a_text.begin(), a_text.end(), [](char c) { return (c & 0xC0) != 0x80; });
}

string first_chars(const string& a_text, size_t a_count)
{
	size_t i = 0;
	for (; i < a_text.size(); i++) {
		if ((a_text[i] & 0xC0) != 0x80 && a_count-- == 0) {
			break;
		}
	}
	return a_text.substr(0, i);
}

u64 hex(const string& a_text) { return strtoull(a_text.c_str(), nullptr, 16); }

static const std::pair<char, string> MARKS[]{ { '&', "&amp;" }, { '<', "&lt;" }, { '>', "&gt;" }, { '"', "&quot;" }, { '\'', "&#x27;" } };

string escape(const string& a_text)
{
	string out;
	for (const char c : a_text) {
		const auto mark = std::find_if(std::begin(MARKS), std::end(MARKS), [&](auto& m) { return m.first == c; });
		mark == std::end(MARKS) ? out += c : out += mark->second;
	}
	return out;
}

string untag(const string& a_html)
{
	return re("&(?:amp|lt|gt|quot|#x27);").sub(re("<[^>]+>").sub(a_html, [](auto&) { return string(); }), [](const Match& m) {
		return string(1, std::find_if(std::begin(MARKS), std::end(MARKS), [&](auto& x) { return x.second == m[0]; })->first);
	});
}
