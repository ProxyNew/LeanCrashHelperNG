// <version>.data, one file per game version (package.py writes them): "LCHDATA1", the number of pieces, then per piece its name
// (16 bytes), position and size. There are three: <version>/i, the index, and packed with xz <version>/n, the names
// (gamenames.py), and <version>/f, where the functions start.
//
// The index holds what an analysis of the game's code (the kernel) found, and no game code: xz blocks of text, a table of them
// (xz), and the table's length in the last 4 bytes. The table has "image <first rva> <end>" per code section, "class <rva of a
// function table> <offset in the object> <class>" and "block <first function> <position> <length>". A block has per function
// "F <rva>"; its instructions, one a line, as "<size> <mnemonic>" with the operands of calls and jumps; "= <answer> <1 when it
// rests on a function not known>"; and per call or memory access "@<rva> <stack depth>" with the places that changed since the
// one before: "<place> <value>", or "-<place>" for one not known any more.
#include "Reader.h"

#include <lzma.h>

#include <fstream>

[[noreturn]] static void damaged() { throw std::runtime_error("LeanCrashHelperNG's data file is damaged; install LeanCrashHelperNG again"); }

static string unpack(const string& a_data)
{
	lzma_stream stream = LZMA_STREAM_INIT;
	if (lzma_stream_decoder(&stream, UINT64_MAX, 0) != LZMA_OK) {
		damaged();
	}
	string               out;
	std::vector<uint8_t> part(1 << 16);
	stream.next_in = reinterpret_cast<const uint8_t*>(a_data.data());
	stream.avail_in = a_data.size();
	lzma_ret state;
	do {
		stream.next_out = part.data();
		stream.avail_out = part.size();
		state = lzma_code(&stream, LZMA_FINISH);
		out.append(reinterpret_cast<const char*>(part.data()), part.size() - stream.avail_out);
	} while (state == LZMA_OK);
	lzma_end(&stream);
	if (state != LZMA_STREAM_END) {
		damaged();
	}
	return out;
}

template <class T>
static T number(const string& a_data, size_t a_at)
{
	T out;
	if (a_at + sizeof(T) > a_data.size()) {
		damaged();
	}
	memcpy(&out, a_data.data() + a_at, sizeof(T));
	return out;
}

string Index::piece(u64 a_at, u64 a_size) const
{
	std::ifstream in(file, std::ios::binary);
	if (a_at + a_size > std::filesystem::file_size(file)) {
		damaged();
	}
	string out(a_size, '\0');
	in.seekg(static_cast<std::streamoff>(a_at));
	if (!in.read(out.data(), static_cast<std::streamsize>(a_size))) {
		damaged();
	}
	return out;
}

Index::Index(const std::filesystem::path& a_data, const string& a_version) :
	file(a_data / (a_version + ".data"))
{
	std::error_code error;
	for (const auto& entry : std::filesystem::directory_iterator(a_data, error)) {
		if (entry.path().extension() == ".data") {
			versions.push_back(utf8(entry.path().stem()));
		}
	}
	if (!among(versions, a_version)) {
		return;
	}
	const auto head = piece(0, 16);
	const auto count = number<u64>(head, 8);
	if (!head.starts_with("LCHDATA1") || count > 1000) {
		damaged();
	}
	std::map<string, std::pair<u64, u64>> pieces;
	const auto                            list = piece(16, 32 * count);
	for (u64 i = 0; i < count; i++) {
		const string name = list.substr(32 * i, 16).c_str();
		pieces[name] = { number<u64>(list, 32 * i + 16), number<u64>(list, 32 * i + 24) };
	}
	const auto whole = [&](const char* a_name) { return unpack(piece(pieces[a_version + a_name].first, pieces[a_version + a_name].second)); };
	names = whole("/n");
	for (const auto& line : lines(whole("/f"))) {
		functions.push_back(hex(line));
	}
	std::sort(functions.begin(), functions.end());
	u64 size = 0;
	std::tie(start, size) = pieces[a_version + "/i"];
	const auto table = number<uint32_t>(piece(start + size - 4, 4), 0);
	for (const auto& line : lines(unpack(piece(start + size - 4 - table, table)))) {
		const auto p = split(line, " ");
		if (p[0] == "image") {
			code.emplace_back(hex(p[1]), hex(p[2]));
		} else if (p[0] == "class") {
			classes[hex(p[1])] = { p[3], std::stoull(p[2]) };
		} else {
			blocks.push_back({ hex(p[1]), std::stoull(p[2]), std::stoull(p[3]), "" });
		}
	}
}

// The lines of the function that starts at a_function, or none.
std::vector<std::string_view> Index::function(u64 a_function)
{
	std::vector<std::string_view> out;
	const auto                    after = std::upper_bound(blocks.begin(), blocks.end(), a_function, [](u64 f, auto& b) { return f < b.first; });
	if (after == blocks.begin()) {
		return out;
	}
	Block& block = *std::prev(after);
	if (block.text.empty()) {
		block.text = "\n" + unpack(piece(start + block.at, block.size));
	}
	const auto   title = format("\nF {:x}\n", a_function);
	const size_t from = block.text.find(title);
	if (from == string::npos) {
		return out;
	}
	const size_t     begin = from + title.size(), next = std::min(block.text.find("\nF ", from + 1), block.text.size());
	std::string_view text = block.text;
	text = begin < next ? text.substr(begin, next - begin) : std::string_view();
	while (!text.empty()) {
		const size_t end = std::min(text.find('\n'), text.size());
		out.push_back(text.substr(0, end));
		text.remove_prefix(std::min(end + 1, text.size()));
	}
	return out;
}

optional<Insn> Index::last_insn(u64 a_function, u64 a_end)
{
	optional<Insn> last;
	u64            at = a_function;
	for (const auto line : function(a_function)) {
		if (at >= a_end || line[0] == '=') {
			break;
		}
		const size_t space = line.find(' ');
		last = Insn{ at, string(line.substr(space + 1)) };
		at += hex(string(line.substr(0, space)));
	}
	return last;
}

std::map<u64, Index::State> Index::states(const std::vector<u64>& a_functions, const std::set<u64>& a_sites, std::map<u64, Answer>& a_answers)
{
	std::map<u64, State> out;
	for (const u64 f : a_functions) {
		if (a_answers.contains(f)) {
			continue;
		}
		Vals          vals;
		optional<u64> site;  // the one read now, when it is asked for
		const auto    keep = [&] {
            if (site) {
                out[*site].vals = vals;
            }
		};
		for (const auto line : function(f)) {
			const auto p = split(string(line), " ");
			if (line[0] == '=') {
				a_answers[f] = { p[1] == "refused", p[2] == "1" };
			} else if (!a_answers.contains(f)) {
				continue;
			} else if (line[0] == '@') {
				keep();
				site = hex(p[0].substr(1));
				if (a_sites.contains(*site) && !out.contains(*site)) {
					out[*site].depth = hex(p[1]);
				} else {
					site.reset();
				}
			} else {
				const bool gone = line[0] == '-';
				const auto place = p[0].substr(gone);
				const Slot slot = place[0] == '+' ? Slot{ "", hex(place.substr(1)) } : Slot{ place };
				if (gone) {
					std::erase_if(static_cast<std::vector<std::pair<Slot, string>>&>(vals), [&](auto& x) { return x.first == slot; });
				} else {
					vals.set(slot, string(line.substr(place.size() + 1)));
				}
			}
		}
		keep();
	}
	return out;
}

bool Index::in_code(u64 a_rva) const
{
	return std::any_of(code.begin(), code.end(), [&](auto& c) { return c.first <= a_rva && a_rva < c.second; });
}

optional<u64> Index::owner(u64 a_rva) const
{
	const auto after = std::upper_bound(functions.begin(), functions.end(), a_rva);
	return after == functions.begin() ? optional<u64>() : *std::prev(after);
}
