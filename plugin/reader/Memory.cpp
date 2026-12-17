// The memory the plugin saved at the crash (src/Snapshot.cpp, LeanCrashHelperNG-memory.bin beside the log).
//
// It gives the kernel's terms real values: the kernel says which places the failing value went through, this says what each
// of them held. It also picks the source that fits where the kernel prints several, finds the entry behind "+?", names an
// object from its own function table, and tells what is at the bad address. Memory the file does not hold reads as none.
#include "Reader.h"

static constexpr u64 BLOCK = 256;

template <class T>
static T number(const string& a_data, size_t a_at)
{
	T out;
	if (a_at + sizeof(T) > a_data.size()) {
		throw std::runtime_error("the memory file is cut short");
	}
	memcpy(&out, a_data.data() + a_at, sizeof(T));
	return out;
}

static std::map<string, u64> registers(const string& a_data, size_t a_at)
{
	std::map<string, u64> out;
	for (size_t i = 0; i <= REGS.size(); i++) {
		out[i < REGS.size() ? REGS[i] : "rip"] = number<u64>(a_data, a_at + 8 * i);
	}
	return out;
}

Memory::Memory(const string& a_data)
{
	if (!a_data.starts_with(std::string_view("CXSNAP1\0", 8))) {
		throw std::runtime_error("not a LeanCrashHelperNG memory snapshot");
	}
	for (size_t at = 8; at + 16 <= a_data.size();) {
		const auto tag = a_data.substr(at, 4);
		const auto size = number<uint32_t>(a_data, at + 4);
		const auto value = number<u64>(a_data, at + 8);
		at += 16;
		if (at + size > a_data.size()) {
			break;  // the game was gone before the file was complete
		}
		if (tag == "EXCP") {
			base = number<u64>(a_data, at + 24);
			regs = registers(a_data, at + 64);
		} else if (tag == "MAPS") {
			for (size_t i = 0; i + sizeof(Range) <= size; i += sizeof(Range)) {
				maps.push_back(number<Range>(a_data, at + i));
			}
		} else if (tag == "THRD") {
			threads.push_back(registers(a_data, at));
		} else if (tag == "BLKS") {
			if (value != size / (8 + BLOCK)) {
				throw std::runtime_error("the memory file is damaged");
			}
			for (u64 i = 0; i < value; i++) {
				blocks[number<u64>(a_data, at + 8 * i)] = a_data.substr(at + 8 * value + BLOCK * i, BLOCK);
			}
		}
		at += size;
	}
}

// Whether it was saved at the crash the log describes: the same place, with the same registers.
bool Memory::fits(const Crash& a_crash) const
{
	return a_crash.base && base == *a_crash.base && std::all_of(a_crash.regs.begin(), a_crash.regs.end(), [&](auto& r) {
		const auto mine = regs.find(r.first);
		return mine != regs.end() && mine->second == r.second->v;
	});
}

optional<string> Memory::bytes(u64 a_at, size_t a_count) const
{
	string out;
	while (out.size() < a_count) {
		const u64  p = a_at + out.size();
		const auto block = blocks.find(p & ~(BLOCK - 1));
		if (block == blocks.end()) {
			return {};
		}
		out += block->second.substr(p % BLOCK, a_count - out.size());
	}
	return out;
}

optional<u64> Memory::read(u64 a_at) const
{
	const auto b = bytes(a_at, 8);
	return b ? optional(number<u64>(*b, 0)) : optional<u64>();
}

string Memory::text(u64 a_at) const  // the text there, at least 4 characters of it, or ""
{
	string out;
	while (out.size() < 260) {
		const auto b = bytes(a_at + out.size(), 1);
		if (!b) {
			return "";
		}
		if (b->front() < ' ' || b->front() > '~') {
			return b->front() || out.size() < 4 ? "" : out;
		}
		out += *b;
	}
	return out;
}

// What is at an address: "free", "reserved", "fixed" (readable only), "data", or "closed" (may not be read).
string Memory::state(u64 a_at) const
{
	const auto after = std::upper_bound(maps.begin(), maps.end(), a_at, [](u64 v, auto& m) { return v < m.begin; });
	if (after == maps.begin() || a_at >= std::prev(after)->end) {
		return "free";
	}
	const uint32_t all = std::prev(after)->protect, protect = all & 0xFF;
	return !protect ? "reserved" : protect == 1 || all & 0x100 ? "closed" : protect == 4 || protect == 8 || protect == 0x40 || protect == 0x80 ? "data" : "fixed";
}

// The class of the object around a place, from the function table there, and how far inside the object the place is.
const std::pair<string, u64>* Memory::class_at(u64 a_at) const
{
	const auto table = read(a_at);
	const auto found = table ? index->classes.find(*table - base) : index->classes.end();
	return found == index->classes.end() ? nullptr : &found->second;
}

// A value the way Crash Logger prints one.
RawP Memory::describe(u64 a_value) const
{
	if (const auto found = class_at(a_value)) {
		const auto& [cls, off] = *found;
		const auto parts = off ? names->parts(cls) : decltype(names->parts(cls))();
		const auto part = std::find_if(parts.begin(), parts.end(), [&](auto& p) { return p.first == found->second; });
		return std::make_shared<Raw>(a_value, off ? "(" + (part == parts.end() ? "void" : part->second) + "*) in " + cls : "(" + cls + "*)", form(a_value - off, cls));
	}
	const auto t = text(a_value);
	return std::make_shared<Raw>(a_value, !t.empty() ? "(char*) \"" + t + "\"" : state(a_value) != "free" ? "(void*)" : format("(size_t) [{}]", a_value), Strs());
}

// The FormID and the plugins that hold a game record (TESForm: files at +8, FormID at +0x14).
Strs Memory::form(u64 a_at, const string& a_class) const
{
	Strs       out;
	const auto f = names->field(a_class, 0x14);
	if (!f || f->name != "formID") {
		return out;
	}
	if (const auto id = bytes(a_at + 0x14, 4)) {
		out.push_back(format("FormID: 0x{:08X}", number<uint32_t>(*id, 0)));
	}
	const auto array = read(a_at + 8);
	const auto head = array && *array ? bytes(*array, 12) : optional<string>();
	if (head) {
		Strs files;
		for (u64 i = 0; i < std::min(number<uint32_t>(*head, 8), 64u); i++) {
			const auto file = read(number<u64>(*head, 0) + 8 * i);
			files.push_back(file && *file ? text(*file + 0x58) : "");
		}
		if (!files.empty() && std::all_of(files.begin(), files.end(), [](auto& x) { return re(R"((?i)\.es[mpl]$)").search(x); })) {
			out.push_back("File: \"" + files.back() + "\"");
			out.push_back("Modified by: " + join(files, " -> "));
		}
	}
	return out;
}

// ---------------------------------------------------------------- the kernel's terms

// The address a place of the kernel's printing stands for. a_known: the log's value for it.
optional<u64> Memory::address(const PlaceP& p, const Known& a_known) const
{
	if (const auto raw = a_known(p)) {
		return raw->v;
	}
	if (p->kind == Place::kImage) {
		return base + p->at;
	}
	if ((p->kind == Place::kLoad || p->kind == Place::kPlus) && p->off) {
		const auto a = address(p->in[0], a_known);
		return !a ? a : p->kind == Place::kPlus ? optional(*a + *p->off) : read(*a + *p->off);
	}
	return {};
}

// A place with its open choice closed by what memory held: the one source, or the one entry, that has the value wanted.
PlaceP Memory::settle(const PlaceP& p, u64 a_want, const Known& a_known) const
{
	std::vector<PlaceP> fit;
	if (p->kind == Place::kOr) {
		std::copy_if(p->in.begin(), p->in.end(), std::back_inserter(fit), [&](auto& x) { return address(x, a_known) == a_want; });
	} else if (p->kind == Place::kLoad && !p->off && a_want >= 0x10000) {
		const auto a = address(p->in[0], a_known);
		for (int64_t o = 0; a && o < 0x1000; o += 8) {
			if (read(*a + o) == a_want) {
				auto found = std::make_shared<Place>(*p);
				found->off = o;
				fit.push_back(found);
			}
		}
	}
	return fit.size() == 1 ? fit[0] : p;
}

// How many other threads had the object at a_at, or a place inside it, in a register.
int Memory::sharing(u64 a_at, u64 a_start) const
{
	return static_cast<int>(std::count_if(threads.begin(), threads.end(), [&](auto& t) {
		return std::any_of(t.begin(), t.end(), [&](auto& r) { return r.first != "rsp" && r.first != "rip" && a_start <= r.second && r.second <= a_at; });
	}));
}
