// What failed and where the value came from, for any stop the processor can make.
#include "Narrate.h"

struct Operand
{
	const Item*   item = nullptr;
	string        role;
	optional<u64> value;
};

// The register that failed: an index too big for any list, else the address.
static Operand operand(const Crash& a_crash, const Trace& a_trace)
{
	const auto ops = a_crash.operands.empty() ? operand_regs(a_crash.insn, a_crash.regs) : a_crash.operands;
	const auto made = [&](const string& r, const string& a_role) {
		const auto it = std::find_if(a_trace.items.begin(), a_trace.items.end(), [&](auto& i) { return i.reg == r; });
		return Operand{ it == a_trace.items.end() ? nullptr : &*it, a_role, a_crash.reg(r)->v };
	};
	const auto table = std::find_if(ops.begin(), ops.end(), [](auto& x) { return x.second != "index"; });
	const bool fixed = table != ops.end() && a_crash.reg(table->first) && a_crash.in_image(a_crash.reg(table->first)->v);  // one inside the game's file is a sound address
	for (const auto& [r, role] : ops) {
		if (role == "index" && a_crash.reg(r) && a_crash.reg(r)->v >= (fixed ? 0x10000u : 0x1000000u)) {
			return made(r, role);
		}
	}
	for (const auto& [r, role] : ops) {
		if (role != "index" && a_crash.reg(r)) {
			return made(r, role);
		}
	}
	return {};
}

static bool writes(const Crash& a_crash)  // whether the crashing instruction writes the memory it names
{
	if (a_crash.access) {
		return a_crash.access->first == "write";
	}
	const auto m = re(R"((?:lock )?(\w+)\s+(?:\w+ ptr )?\[)").match(a_crash.insn);
	return m && !among(Strs{ "cmp", "test", "call", "jmp", "push", "bt", "ucomiss", "comiss" }, m[1]);
}

static RawP last_live(const Item& a_item) { return a_item.path->loads.empty() ? a_item.path->live : a_item.path->loads.back().second; }

// What the saved memory adds: the place the value was read from now holds something else, or other threads were using the object.
static string since(const Item& a_item, const Crash& a_crash)
{
	if (!a_item.raw || !a_item.now || a_item.w.off != 0) {
		return "";
	}
	string s;
	if (*a_item.now != a_item.raw->v) {
		s = " By the time the crash was saved, the place it came from held " + e(kind(*a_item.now, a_crash).what) +
		    " instead: something changed it after this code read it, or the value came another way.";
	}
	const auto holder = a_item.live(a_item.w.place->in[0]);
	const int  n = holder ? a_crash.memory->sharing(holder->v + *a_item.w.place->off, holder->v) : 0;
	return s + (n ? format(" {} other thread{} had the same object in hand, so two parts of the game may have used it at once.", n, n > 1 ? "s" : "") : "");
}

// When the kernel's path ends in a field: what that field says about the crash, from its name and type.
static string mistaken(const Item& a_item, const Names& a_names)
{
	const auto p = a_item.w.place;
	const auto cls = p && p->kind == Place::kLoad && p->off ? typed(a_item.live(p->in[0])) : "";
	const auto f = cls.empty() ? optional<Field>() : a_names.field(cls, *p->off);
	if (!f || !a_item.raw) {
		return "";
	}
	if (f->name == "data.objectReference" && (a_item.raw->v == 0 || a_item.w.off && a_item.raw->v == static_cast<u64>(*a_item.w.off))) {
		return cls == "PlayerCharacter" ? " Here that means the game had not loaded its own records yet, or could not." : " Here that means " + NO_BASE + ".";
	}
	if (!f->pointer() && array_elem(f->type).empty() && a_names.parts(cls).empty() && a_item.raw->v) {
		return " In " + a(named(cls)) + " that place holds " + e(f->type) + ", not an object, so the code is probably treating it as a type it is not.";
	}
	return "";
}

// What Windows calls the stop; any other code is shown by its own name.
static string stopped(const string& a_exception)
{
	static const std::map<string, string> known{
		{ "EXCEPTION_STACK_OVERFLOW", "ran out of stack: some code kept calling itself without end" },
		{ "EXCEPTION_INT_DIVIDE_BY_ZERO", "divided a number by zero" },
		{ "EXCEPTION_IN_PAGE_ERROR", "could not read part of a file that was in use from the disk (a failing drive or a lost connection)" },
		{ "EXCEPTION_ILLEGAL_INSTRUCTION", "reached something the processor refused to run as an instruction" },
		{ "EXCEPTION_PRIV_INSTRUCTION", "reached an instruction no program may run" },
		{ "EXCEPTION_BREAKPOINT", "stopped at a breakpoint, which programs have built in to stop when a check fails" },
	};
	const auto found = known.find(a_exception);
	return found == known.end() ? "" : found->second;
}

// What failed and where the value came from, for any stop the processor can make.
string fault(const Crash& a_crash, const Trace& a_trace)
{
	const auto place = !a_crash.module || a_crash.in_game() ? "the game" : in_mod(a_crash) ? "the mod <b>" + e(*a_crash.module) + "</b>, in its own code," : "<b>" + e(*a_crash.module) + "</b>";
	const auto Place_ = upper_first(place);
	const u64  tried = a_crash.access ? hex(a_crash.access->second) : 0;
	if (a_crash.thrower) {
		string said = strip(re(R"((?m)^\s*Info: (.+)$)").search(section(a_crash.text, "C++ EXCEPTION"))[1]);
		for (const auto& raw : a_crash.reg_values() + a_crash.stack_values()) {
			said = said.empty() ? re(R"re((?i)\(char\*\) "(?=[^"]* )([^"]*(?:error|exception|fail|invalid|cannot|violation)[^"]*))re").search(raw->rest)[1] : said;
		}
		return (*a_crash.thrower == a_crash.game ? "The game" : "<b>" + e(*a_crash.thrower) + "</b>") +
		       (a_crash.gave_up ? " ran into a breakpoint, which programs have built in to stop when they cannot go on." : " reported an error (a C++ exception) that nothing handled, so the game closed.") +
		       (said.empty() ? "" : " An error text in memory at the crash: <q>" + e(first_chars(said, 200)) + "</q>.");
	}
	if (a_crash.patched) {
		return "The game ran code that is not the game's own: the instructions at the crash differ from the game's file. Most likely a mod's DLL changed them; a DLL made for another game version changes the wrong place.";
	}
	if (a_crash.exception == "EXCEPTION_SINGLE_STEP") {
		return "The game stopped on a debug trap (a hardware breakpoint), not on an error: a debugger, a cheat tool or a mod that hooks the game that way usually sets one, and nothing handled it.";
	}
	if (!a_crash.module && a_crash.access && a_crash.access->first != "execute" && a_crash.offset < 1ull << 47 && tried != a_crash.offset) {
		return "The game was running code that belongs to none of its files or DLLs, most likely made by a mod or tool while the game ran (a hook, for example), and that code tried to " +
		       e(a_crash.access->first) + " memory that is not there.";
	}
	if (a_crash.module && !a_crash.in_data && a_crash.insn.starts_with("int3")) {
		return Place_ + " ran into a breakpoint instruction. Either a damaged function pointer led it into the filler between two functions, or the code stops itself there because it cannot go on; the log does not tell which.";
	}
	if (!a_crash.module || a_crash.in_data) {
		const auto what = !a_crash.module ? kind(a_crash.offset, a_crash).what : "its own data, not code";
		const auto by = a_trace.function(0);
		return "The game tried to run code where there is none" + (by.empty() ? "" : ", called from " + by) + ": a function pointer led to " + e(what) +
		       ". Most often an object's function table was damaged, or the object is gone.";
	}
	if (is_allocator(*a_crash.module)) {
		return "The crash is in the memory allocator " + place + ", which is rarely at fault itself: most likely it was given a bad pointer, or its records were damaged earlier by code that wrote past the end of its memory.";
	}
	if (a_crash.exception == "EXCEPTION_ILLEGAL_INSTRUCTION" && re(R"([xyz]mm\d|^(popcnt|crc32|[tl]zcnt|bzhi|pext|pdep|andn|mulx|s[ah][lr]x)\b)").search(a_crash.insn)) {
		return Place_ + " used an instruction this computer's processor refused (" + e(split(a_crash.insn, " ")[0]) +
		       "). Most likely it was built for newer processors: look for a version for older ones, often named after what it needs (SSE, AVX, AVX2, AVX512).";
	}
	auto [it, role, value] = operand(a_crash, a_trace);
	const auto stop = stopped(*a_crash.exception);
	if (!stop.empty() || !value && a_crash.exception != "EXCEPTION_ACCESS_VIOLATION") {
		return Place_ + " " + (stop.empty() ? "stopped with the error " + e(*a_crash.exception) : stop) + ".";
	}
	const bool guessed = !value;
	if (guessed) {  // no register to show: the address it tried, when the log has it
		const auto arg = std::find_if(a_trace.items.begin(), a_trace.items.end(), [&](auto& i) {
			return i.role == "argument" && i.path && last_live(i) && kind(last_live(i)->v, a_crash).sort != "gone";
		});
		if (arg == a_trace.items.end() && !a_crash.access) {
			return Place_ + " used memory that is not there; the log does not show which value led it there.";
		}
		it = arg == a_trace.items.end() ? nullptr : &*arg;
		role = "argument";
		value = it ? last_live(*it)->v : tried;
	}
	u64 v = *value;
	if (it && it->w.place && it->w.off && *it->w.off && static_cast<u64>(*it->w.off) == v) {
		v = 0;  // the place of a field in an object that is not there
	}
	auto [sort, what, means] = kind(v, a_crash);
	const bool impossible = a_crash.access && tried == ~0ull;  // how Windows reports an address the processor refuses
	const auto item_text = [&](const Item& i) { return i.w.place ? item_words(i.w.place, i, a_crash, a_trace).text : ""; };
	const auto ops = a_crash.operands.empty() ? operand_regs(a_crash.insn, a_crash.regs) : a_crash.operands;
	if (re(R"((call|jmp) (qword ptr )?\[)").match(a_crash.insn) && sort == "gone") {
		const auto base = std::find_if(ops.begin(), ops.end(), [](auto& x) { return x.second == "address"; });
		if (const auto there = whole(it ? it->raw : base == ops.end() ? nullptr : a_crash.reg(base->first)); !there.empty()) {  // the object itself is where the list of functions belongs
			const auto text = it ? item_text(*it) : "";
			return Place_ + " tried to call a function of " + e(a(named(there))) + (text.empty() ? "" : " from " + e(text)) +
			       ", but found no usable one at the place it looked. The code was probably given an object of another kind than it expects.";
		} else if (impossible) {
			what = "one that holds no valid function address";
			means = "Possibly the object was already deleted, or it is an object of another kind; the log cannot tell which";
		}
	}
	const auto index = std::find_if(ops.begin(), ops.end(), [&](auto& x) { return x.second == "index" && a_crash.reg(x.first); });
	if (role == "address" && sort == "gone" && index != ops.end() && a_crash.reg(index->first)->v >= 0x1000) {
		what = format("no memory at the address ({:#x}) with the index ({}) added to it", v, a_crash.reg(index->first)->v);
		means = "Either the address was damaged or the index is too big; the log cannot tell which";
	}
	if (guessed && !it && sort == "small") {  // only the place it tried is known, not the value that led there
		what = format("an address next to zero ({:#x})", v);
		means = "Most likely there was no object";
	}
	if (impossible && has(a_crash.insn, "xmm") && v < 1ull << 47 && v % 16) {
		what = format("an address that is not a multiple of 16 ({:#x})", v);
		means = "This instruction needs one, so the code was given the address of something else, or a damaged one";
	}
	if (role == "index") {
		const auto n = static_cast<int64_t>(v);  // an address takes the whole register, also when only its low half was set
		const auto base = std::find_if(a_trace.items.begin(), a_trace.items.end(), [](auto& i) { return i.role == "address" && i.w.place; });
		auto       list = base == a_trace.items.end() ? "" : item_text(*base);
		list = list.empty() ? "a list" : list;
		return Place_ + " looked up an entry in " + e(list) + " with a bad index: " + std::to_string(n) + ", " +
		       e(sort == "text" ? what : n < 0 ? "a negative number" : "a number far past the end of any list") + ". " +
		       (has(list, "Stream") && has(list, "objects") ? "The game was reading a mesh file, so a damaged or wrong-format mesh is the likely cause" :
																"The index was worked out wrongly, or read from memory that holds something else") +
		       ".";
	}
	const auto from = it && it->w.place ? item_words(it->w.place, *it, a_crash, a_trace) : Said();
	if (sort == "image" && !writes(a_crash)) {  // reading what is read-only does not fail
		what = format("an address inside the game's own program ({:#x}), at a place that cannot be read", v);
		means = "Possibly the address was damaged";
	}
	const auto s = Place_ + " tried to " + (writes(a_crash) ? "change " : "use ") + e(from.cls.empty() ? "an object" : a(named(from.cls))) + (from.text.empty() ? "" : " from " + e(from.text)) +
	               ", but found " + e(what) + " instead. " + means + ".";
	if (!it) {
		return s;
	}
	const auto other = reused(*it, a_crash, *a_trace.names);
	return s + mistaken(*it, *a_trace.names) + (other ? other->text : since(*it, a_crash));
}
