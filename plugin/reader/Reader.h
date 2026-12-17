// The crash log, the kernel's values, the game's names and data, and the explanation made of them.
#pragma once
#include "Text.h"

// ---------------------------------------------------------------- the crash log (Crash.cpp)

struct Raw  // a logged value, what the log says of it, and its detail lines
{
	u64    v = 0;
	string rest;
	Strs   detail;
};
using RawP = std::shared_ptr<const Raw>;
using Raws = std::vector<RawP>;
using Regs = std::vector<std::pair<string, RawP>>;  // in the log's order
using Stack = std::map<u64, RawP>;                  // offset from rsp

struct LogFrame
{
	int    index = 0;
	bool   probable = true;
	string module;
	u64    offset = 0;
};

struct Hook  // one the plugin found on the call stack: where, its length and kind, and the module it leads to
{
	string module;
	u64    offset = 0, size = 0;
	string kind, into;
};

using Operands = std::vector<std::pair<string, string>>;  // register, role
class Memory;

struct Crash
{
	explicit Crash(const string& a_text);

	string                              text, version, game, insn;
	optional<string>                    exception, module, thrower;  // module: none for a fault outside every one, whose offset is the address
	u64                                 offset = 0;
	optional<std::pair<string, string>> access;  // read or write, and the address as printed
	std::vector<LogFrame>               frames, probable;  // probable: the ones the logger was sure of
	optional<u64>                       base;              // where the game's image is loaded
	Regs                                regs;
	Stack                               stack;
	std::vector<Hook>                   hooks;
	std::shared_ptr<Memory>             memory;  // when the plugin saved it
	bool                                patched = false, in_data = false, gave_up = false;  // gave_up: the thrower stopped at a breakpoint built into it
	Operands                            operands;
	string                              unanswered;  // why the kernel has no answer

	RawP   reg(const string& a_name) const;
	Raws   reg_values() const;
	Raws   stack_values() const;
	bool   in_game() const { return module == game; }
	bool   in_image(u64 a_value) const { return base && *base && *base <= a_value && a_value < *base + 0x4000000; }
	string name() const { return version.empty() ? "of an unknown version" : (game == "SkyrimVR.exe" ? "VR " : "") + version; }
};

string section(const string& a_text, const string& a_title);
Raws   operator+(Raws a_left, const Raws& a_right);

// ---------------------------------------------------------------- the kernel's values (Place.cpp)

struct Place;
using PlaceP = std::shared_ptr<const Place>;
struct Place
{
	enum Kind
	{
		kArg,
		kImage,
		kAnyImage,
		kLoad,
		kReach,
		kOr,
		kRet,
		kOut,
		kThread,
		kPlus,        // an argument that pointed into an object, not at its start
		kUnknownArg,  // one the caller passed as something the kernel does not follow
	};
	Kind                kind = kArg;
	string              name, text;  // an argument's register; what else the kernel printed
	u64                 at = 0;      // an address in the image
	optional<int64_t>   off;         // none: not known
	std::vector<PlaceP> in;

	bool global() const { return kind == kLoad && in[0]->kind == kImage && in[0]->at == 0; }
};

struct Value  // a pointer (a place and an offset), or other text
{
	PlaceP            place;
	optional<int64_t> off;
	string            text;
};

Value  parse_value(const string& a_text);
string key(const Place& a_place);
bool   has_kind(const Place& a_place, Place::Kind a_kind);  // at one of its roots
PlaceP subst(const PlaceP& a_place, const std::map<string, Value>& a_args);
Strs   sources(const Value& a_value, const string& a_frame, const std::map<u64, string>& a_targets);  // the places a pointer may come from, in words

struct Slot  // where a value is: a register, or an offset from the stack pointer
{
	string reg;
	u64    off = 0;
	bool   operator==(const Slot&) const = default;
};
struct Vals : std::vector<std::pair<Slot, string>>
{
	const string* get(const Slot& a_slot) const;
	const string* get(const string& a_reg) const { return get(Slot{ a_reg }); }
	void          set(const Slot& a_slot, const string& a_value);
};

extern const Strs REGS, ARGS;

// ---------------------------------------------------------------- the data file (Data.cpp)

struct Insn
{
	u64    at = 0;
	string text;
};

class Index  // what the kernel says of one game version (gameindex.py builds it and describes the format)
{
public:
	struct State
	{
		u64  depth = 0;
		Vals vals;
	};
	struct Answer
	{
		bool refused = true, unknown = true;
	};

	Index(const std::filesystem::path& a_data, const string& a_version);  // a_data: the folder; names stays empty without the version's file
	optional<Insn>       last_insn(u64 a_function, u64 a_end);            // the last one before a_end
	std::map<u64, State> states(const std::vector<u64>& a_functions, const std::set<u64>& a_sites, std::map<u64, Answer>& a_answers);
	bool                 in_code(u64 a_rva) const;
	optional<u64>        owner(u64 a_rva) const;  // the function an address is in

	Strs                                  versions;  // the ones in the folder
	string                                names;     // the version's name table
	std::map<u64, std::pair<string, u64>> classes;   // a function table's address -> its class, its offset in the object

private:
	struct Block
	{
		u64    first = 0, at = 0, size = 0;
		string text;
	};
	std::vector<std::string_view>    function(u64 a_function);
	string                           piece(u64 a_at, u64 a_size) const;
	std::filesystem::path            file;
	u64                              start = 0;
	std::vector<std::pair<u64, u64>> code;
	std::vector<Block>               blocks;
	std::vector<u64>                 functions;
};

// ---------------------------------------------------------------- the game's names (Names.cpp)

struct Field
{
	u64    off = 0, size = 0;
	string name, type, kind, pointee;

	bool pointer() const { return kind == "ptr" || kind == "smartptr"; }
};

class Names
{
public:
	Names(const string& a_version, const string& a_table);
	string                              function(u64 a_rva) const;  // "" when it has none
	optional<Field>                     field(const string& a_class, int64_t a_off, int a_depth = 0) const;
	bool                                foreign(const string& a_have, const string& a_want) const;
	std::vector<std::pair<u64, string>> parts(const string& a_class, u64 a_at = 0, int a_depth = 0) const;
	RawP                                relabel(const RawP& a_raw, const std::set<std::pair<u64, string>>& a_whole) const;
	string                              global(optional<int64_t> a_rva) const;  // the class of what it holds, or ""
	bool                                poly(const string& a_class) const { return polymorphic.contains(a_class); }

private:
	using Bases = std::vector<std::pair<string, u64>>;
	std::set<string>                               kin(const string& a_class) const;
	const Bases&                                   bases_of(const string& a_class) const;
	void                                           move(const string& a_version, const Strs& a_row);
	std::unordered_map<string, std::vector<Field>> fields;
	std::unordered_map<string, Bases>              bases;
	std::set<string>                               polymorphic;
	std::unordered_map<u64, string>                globals, funcs;
};

string phrase(const string& a_class);     // a plain phrase for a game type, or ""
string game_system(const Strs& a_names);  // the part of the game, or ""
string array_elem(const string& a_type);  // what a list type holds, or ""
string pointee(const string& a_type);     // what a pointer type points to, or ""

// ---------------------------------------------------------------- the memory the plugin saved (Memory.cpp)

using Known = std::function<RawP(const PlaceP&)>;  // a place -> the value there, or none

class Memory
{
public:
	explicit Memory(const string& a_data);  // throws when it is no snapshot
	bool                          fits(const Crash& a_crash) const;
	optional<u64>                 read(u64 a_at) const;
	string                        state(u64 a_at) const;
	const std::pair<string, u64>* class_at(u64 a_at) const;
	RawP                          describe(u64 a_value) const;
	optional<u64>                 address(const PlaceP& a_place, const Known& a_known) const;
	PlaceP                        settle(const PlaceP& a_place, u64 a_want, const Known& a_known) const;
	int                           sharing(u64 a_at, u64 a_start) const;

	const Names* names = nullptr;
	const Index* index = nullptr;

private:
	optional<string> bytes(u64 a_at, size_t a_count) const;
	string           text(u64 a_at) const;
	Strs             form(u64 a_at, const string& a_class) const;

	struct Range
	{
		u64      begin, end;
		uint32_t protect, unused;
	};
	using Set = std::map<string, u64>;
	std::unordered_map<u64, string> blocks;
	std::vector<Range>              maps;
	std::vector<Set>                threads;
	Set                             regs;
	u64                             base = 0;
};

// ---------------------------------------------------------------- the explanation (Explain.cpp, Narrate.cpp and its parts, Page.cpp, History.cpp)

struct Frame
{
	u64           function = 0, site = 0, ret = 0;
	string        insn;
	bool          cut = false;  // something may have run between the caller's call and this function
	optional<u64> depth, rsp;   // rsp: its stack pointer as an offset into the log's STACK section
	Vals          vals;
	Index::Answer answer;
	Regs          live;
};

struct Path
{
	PlaceP                                          root;
	RawP                                            live;  // the root's
	std::vector<std::pair<optional<int64_t>, RawP>> loads;
};

struct Item  // a register of the failing instruction, or an argument, traced back
{
	string              reg, role;
	RawP                raw;
	Value               w;
	size_t              m = 0;  // the frame w is in
	std::vector<size_t> hops;
	Known               live;
	optional<u64>       now;  // what the place it came from held when the memory was saved
	optional<Path>      path;
};

struct Trace  // what the kernel added to the log; empty when there is nothing to trace
{
	std::vector<Frame>    frames;
	std::vector<Item>     items;
	std::map<u64, string> targets;  // a call site -> what it calls
	const Names*          names = nullptr;
	bool                  at_fault = false;

	string function(size_t a_frame) const { return names && a_frame < frames.size() ? names->function(frames[a_frame].function) : string(); }
};

struct Suspect
{
	string strength, sort, name, why;
	Strs   steps;
};

struct Told
{
	string               what;
	std::vector<Suspect> who;
	Strs                 steps;
};

using File = std::filesystem::path;
Strs     explain_file(const File& a_log, const File& a_page, const File& a_data);  // what it says; the page is written when there is something to explain
Operands operand_regs(const string& a_insn, const Regs& a_held = {}, const Vals& a_vals = {});
Strs     direct(const Crash& a_crash, const Trace& a_trace);

bool   is_mod(const string& a_module, const Crash& a_crash);
bool   is_record(const RawP& a_raw);
Strs   own_lines(const RawP& a_raw);  // the lines about the value itself, not about a record it refers to
string a(const string& a_words);      // with "a" or "an" in front
Told   tell(const Crash& a_crash, const Trace& a_trace);
string brief(const Told& a_told);  // the verdict as one paragraph

string write_page(const File& a_page, const Crash& a_crash, const Trace& a_trace);  // the verdict as plain text

void add_history(const File& a_page, const File& a_log);  // this crash among the folder's others
