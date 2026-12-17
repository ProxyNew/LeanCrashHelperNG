// Any crash in words a player can use: what failed, where the bad value came from, what was involved, what to do.
//
// There is no list of known crashes here. Each part is a complete translation of one input: every exception and place the
// processor can stop at (fault), every 64-bit value (kind), every term the kernel prints (say), and every sort of thing a
// log can tie to the crash (suspects), each sort with its own steps. A crash nobody has seen before is put together from
// the same parts. A suspect is "direct" when it is the failing code or supplied or holds the failing value, "near" when the
// functions that crashed were only working with it or were called by it, "far" when it was only further out on the call stack.
#include "Reader.h"

#include <cmath>

static string e(const string& a_text) { return escape(a_text); }

static bool is_driver(const string& a_module) { return !!re(R"((?i)^(nv\w+|amd\w+|ati\w+|igd\w+|ig\w+icd\w*|vulkan-1|openvr_api|vrclient\w*)\.dll$)").match(a_module); }
static bool is_allocator(const string& a_module) { return !!re(R"((?i)^(tbbmalloc\w*|mimalloc\w*|jemalloc\w*|rpmalloc\w*)\.dll$)").match(a_module); }

static bool is_system(const string& a_module)
{
	return !!re(R"((?i)^(kernel32|kernelbase|ntdll|ucrtbase\w*|vcruntime\w*|msvcp\w*|user32|win32u|gdi32\w*|d3d\w+|dxgi|combase|)"
			  R"(xaudio2_\d|steam_api64|skse64\w*|sksevr\w*|rpcrt4|ole32|ws2_32|xinput\w*|dinput8|bink2w64)\.(dll|exe)$)")
	    .match(a_module);
}

bool is_mod(const string& a_module, const Crash& a_crash)
{
	return !a_module.empty() && a_module != a_crash.game && !is_system(a_module) && !is_driver(a_module) && !is_allocator(a_module);
}

static bool in_mod(const Crash& a_crash) { return is_mod(a_crash.module.value_or(""), a_crash); }

// ---------------------------------------------------------------- a value

struct Kind
{
	string sort, what, means;  // what finding it where an address belongs means
};

static float as_float(uint32_t v)
{
	float out;
	memcpy(&out, &v, 4);
	return out;
}

static string as_text(u64 v)  // the characters a value is made of, when it is text: 4 to 8 of them, then only zeros
{
	char bytes[8];
	memcpy(bytes, &v, 8);
	const auto t = rstrip(string(bytes, 8), '\0');
	if (std::any_of(t.begin(), t.end(), [](char c) { return c < ' ' || c > '~'; })) {
		return "";
	}
	return t.size() >= 4 && re(t.size() < 8 ? R"([A-Za-z0-9_ ./\\:;,'()\[\]-]+)" : "[ -~]+").full(t) ? t : "";
}

static Kind kind(u64 v, const Crash& a_crash)
{
	if (v == 0) {
		return { "null", "nothing there (null)", "Most often that means the object does not exist: it was never loaded, never set up, or already removed" };
	}
	if (v < 0x10000) {
		return { "small", format("the small number {}", v), "The memory there holds other data than the code expects, or the object around it does not exist" };
	}
	if (const auto t = as_text(v); !t.empty()) {
		return { "text", "a piece of text ('" + t + "')", "Text was written over that memory, or the code read the wrong place" };
	}
	const auto hi = static_cast<uint32_t>(v >> 32), lo = static_cast<uint32_t>(v);
	const auto between = [](float f, double a_to) { return 1e-4 < std::abs(static_cast<double>(f)) && std::abs(static_cast<double>(f)) < a_to; };
	const auto low = as_float(lo), high = as_float(hi);
	if (!hi && (lo & 0xFFFF) == 0 && between(low, 1e7)) {
		return { "float", format("what looks like a number with a decimal point ({:g})", low), "The code probably took a plain number for an object, or is looking at the wrong kind of object" };
	}
	const bool canonical = v < 0x0000800000000000 || v >= 0xFFFF800000000000;
	if (a_crash.in_image(v)) {
		return { "image", "a fixed part of the game's own program, which is read-only", "The code was probably handed a built-in object where it needs one it can change" };
	}
	for (const auto& raw : a_crash.reg_values() + a_crash.stack_values()) {  // the log names the DLL an address lies in
		if (const auto in = raw->v == v ? re(R"(-> (\S.*?\.(?i:dll|exe))\+)").search(raw->rest) : Match(); in) {
			return { "image", "a fixed part of " + in[1] + ", not an object", "Possibly the object was damaged or already deleted, or the code read the wrong place" };
		}
	}
	const auto fill = [](uint32_t x) { return x == 0xDDDDDDDD || x == 0xFEEEFEEE || x == 0xCDCDCDCD || x == 0xBAADF00D || x == 0xDEADBEEF; };
	if (fill(hi) || fill(lo)) {
		return { "freed", "a fill pattern that marks freed or never-set memory", "Most likely the object was already deleted, or never set up" };
	}
	if (!canonical && (low == 0 || between(low, 1e6)) && (high == 0 || between(high, 1e6))) {
		return { "float", format("what looks like two numbers with a decimal point ({:g} and {:g})", low, high),
			"The code probably took plain numbers for an object: that memory was reused, or it is looking at the wrong kind of object" };
	}
	if (v < 1ull << 47 && a_crash.memory) {
		const auto state = a_crash.memory->state(v);
		if (state == "free" || state == "reserved") {
			return { "gone", format("an address ({:#x}) where there is no memory", v), "The memory was given back before this code used it, or the address was damaged" };
		}
		if (state == "data") {
			return { "data", format("an address ({:#x}) that does exist", v), "The failing part lies past the memory that is there, or it was released at that very moment" };
		}
		return { "gone", format("an address ({:#x}) that may not be used this way", v), "The address was damaged, or points at the wrong thing" };
	}
	if (v < 1ull << 47) {
		return { "gone", format("an address ({:#x}) with nothing usable behind it", v),
			"Possibly the object was already deleted, or the address was damaged; the log cannot tell which" };
	}
	return { "garbage", format("a value that is not a valid address ({:#x})", v),
		"Possibly the object was deleted and its memory reused, or something wrote over it; the log cannot tell which" };
}

// ---------------------------------------------------------------- a kernel term

string a(const string& a_words)
{
	if (re("(an?|the) ").match(a_words)) {
		return a_words;
	}
	return (has("AEIOUaeiou", a_words.substr(0, 1)) ? "an " : "a ") + a_words;
}

static string named(const string& a_class)  // a class for a player: the plain phrase when there is one, with the game's own name
{
	const auto p = phrase(a_class);
	return p.empty() ? a_class + " object" : p + " (" + a_class + ")";
}

static string typed(const RawP& a_raw)  // the class the log shows for a live value, or ""
{
	const auto t = a_raw ? re(R"(\(([^)]*)\))").match(a_raw->rest)[1] : "";
	const auto name = strip(rstrip(re("^`anonymous namespace'::").sub(t, [](auto&) { return ""; }), '*'));
	return re(R"([A-Za-z_][\w:]*)").full(name) && !among(Strs{ "void", "size_t", "char", "int", "float" }, name) ? name : "";
}

static string whole(const RawP& a_raw)  // the class of the object a live value points to or into (Names::relabel marks a pointer to an inner part)
{
	const auto m = a_raw ? re(R"(\(\w+\*\) in (\w+)$)").match(a_raw->rest) : Match();
	return m ? m[1] : typed(a_raw);
}

struct Said
{
	string text, cls;  // what is stored there, "" when nothing on the way has a name; its class or ""
	bool   list = false;
};

static string inside(const string& a_holder) { return a_holder.empty() || a_holder.starts_with("something inside ") ? a_holder : "something inside " + a_holder; }

// Any place the kernel prints. a_root gives the words for its root.
static Said say(const PlaceP& p, const Known& a_live, const Names& a_names, const std::function<string(const Place&)>& a_root)
{
	if (p->global()) {
		const auto cls = a_names.global(p->off);
		return { cls.empty() ? "" : "the game's " + cls, cls };
	}
	if (p->kind == Place::kOr) {
		Strs             words;
		std::set<string> classes;
		for (const auto& x : p->in) {
			const auto one = say(x, a_live, a_names, a_root);
			add_new(words, one.text);
			classes.insert(one.cls);
		}
		return { among(words, string()) ? "" : join(words, " or "), classes.size() == 1 ? *classes.begin() : "" };
	}
	if (p->in.empty()) {
		return { a_root(*p), typed(a_live(p)) };
	}
	auto [text, cls, list] = say(p->in[0], a_live, a_names, a_root);
	if (p->kind != Place::kLoad) {
		return { inside(cls.empty() ? text : a(named(cls))) };
	}
	const auto held = a_live(p->in[0]);
	const auto seen = typed(held);
	if (!seen.empty() && !a_names.foreign(seen, cls)) {  // else other data has taken that place: say what belongs there
		cls = seen;
	}
	cls = cls == "void" ? "" : cls;
	if (list) {
		return { "an entry of " + text, cls };
	}
	if (cls.empty()) {
		return { inside(text) };
	}
	const auto holder = cls == seen && whole(held) != cls ? "the " + cls + " part of " + a(named(whole(held))) : a(named(cls));
	auto       f = p->off ? a_names.field(cls, *p->off) : optional<Field>();
	if (f && !f->pointer() && array_elem(f->type).empty() && !a_names.parts(cls).empty()) {
		f.reset();  // no pointer is kept there, so this is more likely a pointer to a part further inside the object
	}
	if (f) {
		const auto elem = array_elem(f->type), inner = pointee(f->pointee), type = pointee(f->type);
		if (!elem.empty() || f->kind == "ptr" && !inner.empty()) {
			return { "the " + split(f->name, ".")[0] + " list of " + holder, elem.empty() ? inner : pointee(elem).empty() ? elem : pointee(elem), true };
		}
		return { "the " + f->name + " of " + holder, !f->pointer() ? "" : f->pointee.empty() ? type : f->pointee };
	}
	return { p->off == 0 && a_names.poly(cls) ? "the function table of " + holder : inside(holder) };
}

// ---------------------------------------------------------------- what the log ties to the crash

struct Record  // a record or model under a live value
{
	string type, name, id;
	Strs   chain;  // the plugins that edit it
	string base_id;
	Strs   base_chain;
	string mesh;
	bool   brief = false;  // told on one line: its plugin is one that has the record, not always the last
	bool   deleted = false, broken = false;  // broken: a placed object whose base object is missing
};

Strs own_lines(const RawP& a_raw)
{
	Strs   out;
	size_t least = string::npos;
	for (const auto& d : a_raw ? a_raw->detail : Strs()) {
		const auto   line = lstrip(d);
		const size_t depth = d.size() - line.size();
		if (line.empty() || depth > least) {
			continue;
		}
		if (depth < least) {
			least = depth;
			out.clear();
		}
		out.push_back(rstrip(line));
	}
	return out;
}

static optional<Record> record(const RawP& a_raw)
{
	if (!a_raw) {
		return {};
	}
	auto       d = own_lines(a_raw);
	Strs       base;  // a placed object's lines have its base record's among them, from "Object Reference:" to that record's FormType
	const bool no_base = among(d, string("Object Reference: None"));
	if (const auto i = std::find(d.begin(), d.end(), "Object Reference:"); i != d.end()) {
		auto j = std::find_if(i, d.end(), [](auto& x) { return x.starts_with("FormType:"); });
		j = j == d.end() ? j : j + 1;
		base.assign(i, j);
		d.erase(i, j);
	}
	const auto get = [](const string& a_key, const Strs& a_lines) -> string {
		for (const auto& x : a_lines) {
			if (const auto m = re(a_key + R"re(: "?([^"]+?)"?$)re").match(x)) {
				return m[1];
			}
		}
		return "";
	};
	const auto plugins = [&](const Strs& a_lines) {
		Strs out;
		for (const auto& x : split(get("Modified by", a_lines), "->")) {
			if (!strip(x).empty()) {
				out.push_back(strip(x));
			}
		}
		for (const auto& x : a_lines) {
			const auto m = re(R"re(File: "([^"]+)")re").match(x);
			if (out.empty() && m && re(R"((?i)\.es[mpl]$)").search(m[1])) {
				out.push_back(m[1]);
			}
		}
		return out;
	};
	const auto form_id = [&](const Strs& a_lines) {
		const auto id = get("FormID", a_lines);
		return re("0x[0-9A-Fa-f]{1,8}").full(id) ? id : "";
	};
	Record out;
	out.id = form_id(d);
	out.mesh = re(R"re((?i)File: "([^"]+\.nif)")re").search(join(a_raw->detail, "\n"))[1];
	const auto brief = re(R"re(^\(\w+\*\)(?: "([^"]*)")? \[(0x[0-9A-Fa-f]{1,8})\] \("([^"]+)"\))re").match(a_raw->rest);
	if (out.id.empty() && brief) {
		out.id = brief[2];
		out.name = brief[1];
	}
	if (out.id.empty() ? out.mesh.empty() : hex(out.id) == 0x7 || hex(out.id) == 0x14) {  // the player is on every stack
		return {};
	}
	out.type = whole(a_raw);
	if (out.type == "BGSDefaultObjectManager") {  // the game has one, always in use
		return {};
	}
	for (const auto& name : { get("Name", d), get("Full Name", d), get("Name", base), get("EditorID", d) }) {
		out.name = out.name.empty() ? name : out.name;
	}
	out.chain = plugins(d);
	if (out.chain.empty() && brief) {
		out.chain = { brief[3] };
		out.brief = true;
	}
	out.base_id = form_id(base);
	out.base_chain = out.base_id.empty() ? Strs() : plugins(base);
	out.deleted = std::any_of(d.begin(), d.end(), [](auto& x) { return x.starts_with("Flags:") && has(x, "kDeleted"); });
	out.broken = out.type == "TESObjectREFR" && no_base;
	return out;
}

bool is_record(const RawP& a_raw) { return record(a_raw).has_value(); }

static string version_of(const Crash& a_crash, const string& a_dll)
{
	return re(R"((?im)^\t)" + quoted(a_dll) + R"(\s+v?([\d.]+)\s*$)").search(section(a_crash.text, "SKSE PLUGINS"))[1];
}

// The plugin function and source line Crash Logger printed for a call-stack frame, as ", in ...", or "".
static string source(const Crash& a_crash, int a_index)
{
	const auto m = re(format(R"((?m)^\s*\[\s*{}\s*\](?:\[[PS]\])?\s[^|\n]*\|\s*(\S.*?):(\d+) (.+?)\s*$)", a_index)).search(a_crash.text);
	if (!m) {
		return "";
	}
	auto f = re(R"(([A-Za-z_~][\w:~]*(?:::[\w~]+)+)\()").search(m[3])[1];
	if (f.empty()) {
		auto parts = split(re(R"(\?([\w@]+?)@@)").match(m[3])[1], "@");
		std::reverse(parts.begin(), parts.end());
		f = join(parts, "::");
	}
	const auto place = m[1].substr(m[1].find_last_of("\\/") + 1) + ":" + m[2];
	return ", in " + e(f.empty() ? place : f + " (" + place + ")");
}

static Strs dll_steps(const Crash& a_crash, const string& a_dll)
{
	const auto dll = "<b>" + e(a_dll) + "</b>";
	if (lower(a_dll).starts_with("usvfs")) {
		return { "Update Mod Organizer 2: " + dll + " is the part of it that shows your mods to the game. If it still crashes, report it to its authors with this log." };
	}
	const auto v = version_of(a_crash, a_dll);
	return { "Check that " + dll + (v.empty() ? "" : " (the log shows version " + v + ")") + " is its newest build and the one made for Skyrim " + a_crash.name() + ".",
		"To test, turn off the mod that contains " + dll + " and repeat what you were doing. If the crash stops, send its author this log: the fault is in it, or in what another mod gave it." };
}

static bool by_mod(const Strs& a_chain)  // whether the game uses a mod's version of the record
{
	static const Strs vanilla{ "skyrim.esm", "update.esm", "dawnguard.esm", "hearthfires.esm", "dragonborn.esm", "skyrimvr.esm" };
	return !a_chain.empty() && !among(vanilla, lower(a_chain.back()));
}

static Strs file_steps(const string& a_name)
{
	const auto name = "<b>" + e(a_name) + "</b>";
	if (lower(a_name).ends_with(".ess")) {
		return { "Load an older save than " + name + ". If that works, this save is damaged or needs a mod that is no longer installed." };
	}
	if (re(R"((?i)\.(ini|json|toml|txt)$)").search(a_name)) {
		return { "Open " + name + " and look for a typing mistake or a plugin, name or form ID that no longer exists; or move the file away to test." };
	}
	if (lower(a_name).ends_with(".hkx")) {  // behaviour files are mostly made by these tools, not supplied by a mod
		return { "Run your animation tool again (Pandora, Nemesis or FNIS), as after every change to animation mods. If it still crashes, find which mod supplies " + name + "." };
	}
	return { "Find which mod supplies " + name + " (Mod Organizer 2: the Data tab, search for " + e(a_name.substr(a_name.find_last_of("\\/") + 1)) +
			 "). Reinstall that mod, or hide its copy of the file so another one is used." };
}

static Strs record_steps(const Record& r)
{
	if (r.broken && !r.chain.empty()) {
		return { "Open " + r.id + " in xEdit and look at its base object (NAME) in <b>" + e(r.chain.back()) +
				 "</b>: it is missing. Install the version of that plugin made for the mods you have, or turn the plugin off on a copy of the save to test." };
	}
	Strs out;
	if (by_mod(r.base_chain)) {
		out.push_back("Open " + r.base_id + ", the record this object is made from, in xEdit and compare the version from <b>" + e(r.base_chain.back()) +
					  "</b>, the one the game uses, with the others. Update that plugin, or turn it off on a copy of the save to test.");
	}
	if (!r.id.empty() && !lower(r.id).starts_with("0xff")) {  // a temporary object gets another ID each time
		if (by_mod(r.chain)) {
			out.push_back("Open " + r.id + " in xEdit and compare the version from <b>" + e(r.chain.back()) +
						  "</b>" + (r.brief ? "" : ", the one the game uses,") + " with the others. Update that plugin, or turn it off on a copy of the save to test.");
		}
		if (r.type == "TESObjectREFR" || r.type == "Character" || r.type == "Actor") {
			out.push_back("To test whether this object is the trigger: before the crash happens, open the console, type <code>prid " + r.id.substr(2) +
						  "</code>, then <code>disable</code>. Do not save afterwards.");
		}
	}
	if (!r.mesh.empty()) {
		out.push_back(file_steps(r.mesh)[0]);
	}
	return out;
}

static string describe(const Record& r)
{
	return (!r.type.empty() ? a(named(r.type)) : !r.mesh.empty() ? "a model" : "an object") + (r.name.empty() ? "" : " \"" + e(r.name) + "\"") +
	       (r.deleted ? " that was already marked as deleted" : "") +
	       (r.id.empty() ? "" : " (" + r.id + (r.chain.empty() ? "" : r.brief ? ", in " + e(r.chain.back()) : ", as " + e(r.chain.back()) + " sets it up") + ")") +
	       (by_mod(r.base_chain) ? ", made from " + r.base_id + ", as " + e(r.base_chain.back()) + " sets it up" : "") +
	       (r.mesh.empty() ? "" : ", with the model " + e(r.mesh));
}

struct Script
{
	string native, file, plugin;
};

// The Papyrus script that was running a native function, from the log.
static optional<Script> script(const Crash& a_crash)
{
	std::vector<Strs> traces;
	const auto        parts = split(a_crash.text, "Stack Trace:");
	for (size_t i = 1; i < parts.size(); i++) {
		auto trace = lines(parts[i]);
		std::erase_if(trace, [](auto& l) { return !l.starts_with("[") || !has(l, " - \""); });
		traces.push_back(trace);
	}
	if (traces.empty()) {
		auto trace = lines(a_crash.text);
		std::erase_if(trace, [](auto& l) { return !re(R"re(\s*\[.+ - "[^"]+\.psc" Line)re").match(l); });
		traces.push_back(trace);
	}
	std::erase_if(traces, [](auto& t) { return t.empty(); });
	const auto native = re(R"re(NativeFunction[^\n]*\n\s*Function: "(\w+)")re").search(a_crash.text)[1];
	auto       trace = std::find_if(traces.begin(), traces.end(), [&](auto& t) { return !native.empty() && re(R"((?i)\.)" + native + R"(\(\))").search(t[0]); });
	trace = trace == traces.end() ? traces.begin() : trace;
	for (const auto& line : trace == traces.end() ? Strs() : *trace) {
		if (const auto m = re(R"re(\s*(.+?) - "([^"]+\.psc)" Line)re").match(line)) {
			string plugin;
			if (const auto id = re(R"(\(([0-9A-F]{8})\))").search(m[1])[1]; !id.empty()) {
				const auto slot = id.starts_with("FE") ? format(R"(FE:\s*0*{:X})", hex(id.substr(2, 3))) : R"(\s*)" + id.substr(0, 2);
				plugin = re(R"((?m)^\t\[)" + slot + R"(\]\s+(.+?)\s*$)").search(section(a_crash.text, "PLUGINS"))[1];
			}
			return Script{ native, m[2], plugin };
		}
	}
	return {};
}

// The log's stack slots that belong to the innermost call-stack frames: up to the return address of the last.
static Raws own_stack(const Crash& a_crash, size_t a_frames)
{
	auto end = a_crash.stack.begin();
	for (size_t i = 1; i < std::min(a_crash.probable.size(), a_frames + 1); i++) {
		const auto tail = lower(format("{}+{:07X}", a_crash.probable[i].module, a_crash.probable[i].offset));
		const auto slot = std::find_if(end, a_crash.stack.end(), [&](auto& x) { return has(lower(x.second->rest), tail); });
		end = slot == a_crash.stack.end() ? end : std::next(slot);
	}
	Raws out;
	for (auto at = a_crash.stack.begin(); at != end; ++at) {
		out.push_back(at->second);
	}
	return out;
}

// Names of game files among the text values, nearest first.
static Strs files(const Raws& a_raws)
{
	const auto& asset = re(R"((?i)([\w\[][\w \\/.'()&+\[\],!@#$~=-]*\.(?:nif|tri|dds|hkx|egm|egt|btr|bto|btt|swf|fuz|xwm|wav|ess|bsa|ini|json|toml|txt))\b)");
	Strs        out;
	for (const auto& raw : a_raws) {
		const auto text = re(R"re(\(char\*\) "([^"]*)")re").search(raw->rest)[1];
		const bool variable = !!re("[A-Z][A-Z0-9_]+=").match(text);  // an environment variable: Windows keeps them all in memory
		const auto m = !variable && length(text) < 200 && (raw->v & 0xFFFFFFFF) > 0xFFFF ? asset.search(text) : Match();  // else a pointer half overwritten by a small number
		const bool part = m && m.begin && has("\\/", text.substr(m.begin - 1, 1)) && m[1].find_first_of("\\/") == string::npos;  // only the end of a longer path
		if (m && !part && !re(R"((?i)skyrim(prefs|custom|vr)?\.ini$)").search(m[1])) {
			add_new(out, strip(m[1]));
		}
	}
	return out;
}

static const string NO_BASE =  // what an empty data.objectReference means for a player
	"the object has no base object: the record that says what it is (a lamp, a wall, an NPC) does not exist in this load order. "
	"Usual causes are a patch built for other versions of the mods it patches, or a removed mod whose objects another plugin still places";

// The mod DLL that called the outermost traced game function, when the value is an argument of that call; else "".
static string handed(const Crash& a_crash, const Trace& a_trace, const Item& a_item)
{
	const auto& probable = a_crash.probable;
	const auto  game = std::find_if(probable.begin(), probable.end(), [&](auto& f) { return f.module == a_crash.game; });
	const auto  n = static_cast<size_t>(game - probable.begin()) + a_trace.frames.size();
	const bool  from_call = a_item.m + 1 == a_trace.frames.size() && a_item.w.place && (has_kind(*a_item.w.place, Place::kArg) || has_kind(*a_item.w.place, Place::kUnknownArg));
	return from_call && game != probable.end() && n < probable.size() && is_mod(probable[n].module, a_crash) ? probable[n].module : "";
}

static Said item_words(const PlaceP& a_place, const Item& a_item, const Crash& a_crash, const Trace& a_trace)
{
	return say(a_place, a_item.live, *a_trace.names, [&](const Place& p) {
		const auto mod = p.kind == Place::kArg || p.kind == Place::kUnknownArg ? handed(a_crash, a_trace, a_item) : "";
		return mod.empty() ? "" : "what " + mod + " handed the game";
	});
}

struct Reused
{
	string text;
	u64    held = 0;
};

// The object on the kernel's path whose place now holds an object of another kind.
static optional<Reused> reused(const Item& a_item, const Crash& a_crash, const Names& a_names)
{
	for (auto p = a_crash.memory ? a_item.w.place : nullptr; p && p->kind == Place::kLoad && p->off; p = p->in[0]) {
		const auto holder = a_item.live(p->in[0]), held = a_item.live(p);
		const auto f = a_names.field(typed(holder), *p->off);
		const auto want = !f || !f->pointer() ? "" : f->pointee.empty() ? pointee(f->type) : f->pointee;
		if (a_names.foreign(typed(held), want)) {
			const auto r = record(held), owner = record(holder);
			return Reused{ " The saved memory shows more: the " + f->name + " of " + (owner ? describe(*owner) : a(named(whole(holder)))) + " should be " + a(named(want)) +
					           ", but that memory now holds " + (r ? describe(*r) : a(named(whole(held)))) +
					           ". Most likely the original was deleted and its memory given to something else while the game still used the old address; a damaged address would look the same.",
				held->v };
		}
	}
	return {};
}

// Everything the log and the kernel tie to the crash, strongest first.
static std::vector<Suspect> suspects(const Crash& a_crash, const Trace& a_trace)
{
	std::vector<Suspect> out;
	const auto           add = [&](const string& a_strength, const string& a_sort, const string& a_name, const string& a_why, const Strs& a_steps) {
        if (std::none_of(out.begin(), out.end(), [&](auto& s) { return lower(s.name) == lower(a_name); })) {
            out.push_back({ a_strength, a_sort, a_name, a_why, a_steps });
        }
	};
	const auto& probable = a_crash.probable;
	const auto  module = a_crash.module.value_or("");
	const auto  first = [&](auto a_test) { return static_cast<size_t>(std::find_if(probable.begin(), probable.end(), a_test) - probable.begin()); };
	if (a_crash.thrower && is_mod(*a_crash.thrower, a_crash)) {
		add("direct", "dll", *a_crash.thrower, "raised the error", dll_steps(a_crash, *a_crash.thrower));
	}
	size_t reach = 3;  // how many frames out still counts as near; all of a crashing mod's own
	if (in_mod(a_crash)) {
		add("direct", "dll", module, "was running when it crashed" + source(a_crash, probable.empty() ? 0 : probable[0].index), dll_steps(a_crash, module));
		reach = std::max(reach, first([&](auto& f) { return f.module != module; }));
	}
	for (const auto& h : a_crash.hooks) {
		if (h.module == module && h.offset <= a_crash.offset && a_crash.offset < h.offset + h.size) {
			add("direct", "dll", h.into, "changed the game code that crashed (recorded by the LeanCrashHelperNG plugin)", dll_steps(a_crash, h.into));
		}
	}
	const auto slot = (!a_crash.module || probable.size() == 1) && a_crash.stack.contains(0) ? re(R"(-> (\S.*?\.dll)\+)").search(a_crash.stack.at(0)->rest)[1] : "";
	if (is_mod(slot, a_crash)) {  // a call to a bad address: the caller's return address is on top of the stack
		add(a_crash.module ? "near" : "direct", "dll", slot,
			a_crash.module ? "has its address on top of the stack, so it may have called the code that crashed" : "most likely made the call that crashed: its address is on top of the stack", dll_steps(a_crash, slot));
	}
	if (out.empty() && probable.size() < 2) {  // the log lost the call stack: the first mod's address near the top of the stack
		for (auto at = a_crash.stack.begin(); at != a_crash.stack.end() && at->first < 0x100; ++at) {
			if (const auto dll = re(R"(\(void\* -> (\S.*?\.dll)\+)").match(at->second->rest)[1]; is_mod(dll, a_crash)) {
				add("near", "dll", dll, "has its address close to the top of the stack, so it may have led to the code that crashed", dll_steps(a_crash, dll));
				break;
			}
		}
		const auto scanned = std::find_if(a_crash.frames.begin(), a_crash.frames.end(), [&](auto& f) { return is_mod(f.module, a_crash); });
		if (out.empty() && scanned != a_crash.frames.end()) {
			add("near", "dll", scanned->module, "is the first mod among the addresses left on the stack, so it may have led to the code that crashed", dll_steps(a_crash, scanned->module));
		}
	}
	// the DLL the innermost run of game (or system) code was called from; the kernel says whether the bad value came in there
	if (const size_t k = first([&](auto& f) { return is_mod(f.module, a_crash) && f.module != module; }); k < probable.size()) {
		const auto& dll = probable[k].module;
		const bool  gave = std::any_of(a_trace.items.begin(), a_trace.items.end(), [&](auto& it) { return it.role != "argument" && handed(a_crash, a_trace, it) == dll; });
		const bool own_thread = std::none_of(probable.begin() + k, probable.end(), [&](auto& f) { return f.module == a_crash.game; });  // nothing of the game called it
		if (gave || k <= reach || own_thread) {
			add(gave ? "direct" : "near", "dll", dll,
				(gave ? "gave the game the value that failed, or passed it on" : in_mod(a_crash) ? (!k || probable[k - 1].module == module ? "called <b>" : "called the game's code that called <b>") + e(module) + "</b>, which crashed" : k == 1 ? "called the code that crashed" : "called the code that led to the crash") +
					source(a_crash, probable[k].index),
				dll_steps(a_crash, dll));
		}
	}
	if (re("(?i)^(openvr_api|vrclient)").match(a_crash.thrower.value_or(module))) {
		add("direct", "driver", a_crash.thrower.value_or(module), "connects the game to the headset, and was running when it crashed",
			{ "Check that the headset is connected and its program runs, and update what runs VR for you (SteamVR or the headset's own program); if you replaced <b>openvr_api.dll</b> (OpenComposite does), update that or put the original back." });
	} else if (is_driver(module)) {
		add("direct", "driver", module, "is the graphics driver, and was running when it crashed",
			{ "Update or cleanly reinstall the graphics driver, and turn off overlays, ReShade, upscalers and frame generation to test." });
	}
	Strs functions;
	for (size_t n = 0; n < a_trace.frames.size(); n++) {
		functions.push_back(a_trace.function(n));
	}
	const auto running = [&](const char* a_pattern) { return re(a_pattern).search(join(functions, "\n")); };
	if (const auto s = running("NativeFunctionBase::Call") ? script(a_crash) : optional<Script>()) {
		add("direct", "script", s->file,
			"is, by the script trace in the log, the Papyrus script that was calling the game" + (s->native.empty() ? "" : "'s " + s->native + " function") + (s->plugin.empty() ? "" : "; it belongs to <b>" + e(s->plugin) + "</b>"),
			{ "Update the mod that has <b>" + e(s->plugin.empty() ? s->file : s->plugin) + "</b>. If it still crashes, report it to its author with this log" +
				(s->plugin.empty() ? "." : " and the script name " + e(s->file) + ".") });
	}
	std::set<u64> taken;  // it only happens to lie there now: no suspect
	Raws          paths;
	for (const auto& it : a_trace.items) {
		if (const auto r = reused(it, a_crash, *a_trace.names)) {
			taken.insert(r->held);
		}
		if (it.path) {
			paths.push_back(it.path->live);
			for (const auto& [_, raw] : it.path->loads) {
				paths.push_back(raw);
			}
		}
	}
	const auto held_record = [&](const RawP& a_raw) { return a_raw && !taken.contains(a_raw->v) ? record(a_raw) : optional<Record>(); };
	std::reverse(paths.begin(), paths.end());
	for (const auto& raw : paths) {
		if (const auto r = held_record(raw)) {
			add("direct", "record", r->id.empty() ? r->mesh : r->id, "is on the path to the failing value: " + describe(*r), record_steps(*r));
		}
	}
	const auto is_save = [](const string& f) { return lower(f).ends_with(".ess"); };
	const auto near_values = a_crash.reg_values() + own_stack(a_crash, reach);
	string     save;
	for (const auto& f : files(a_crash.stack_values())) {
		save = is_save(f) && length(f) > length(save) ? f : save;
	}
	// only while one is loaded: otherwise the save did nothing
	if (!save.empty() && !in_mod(a_crash) && (running("LoadGame") || has(a_crash.text, "BGSLoadGameBuffer"))) {
		add("near", "file", save, "is a save whose name was in memory while the game was loading one",
			file_steps(save));
	}
	auto names = files(near_values);
	std::erase_if(names, is_save);
	for (size_t i = 0; i < std::min<size_t>(2, names.size()); i++) {
		add("near", "file", names[i], "is a file named in the registers or on the stack close to the crash", file_steps(names[i]));
	}
	std::vector<std::pair<Record, bool>> held;  // and whether a register held it
	for (size_t i = 0; i < near_values.size(); i++) {
		if (const auto r = held_record(near_values[i])) {
			held.emplace_back(*r, i < a_crash.regs.size());
		}
	}
	std::stable_partition(held.begin(), held.end(), [](auto& x) { return x.first.broken; });
	const bool known = !out.empty() && std::any_of(out.begin(), out.end(), [](auto& s) { return s.strength == "direct"; });
	for (const auto& [r, in_register] : held) {
		if (std::count_if(out.begin(), out.end(), [](auto& s) { return s.sort == "record"; }) < 2) {
			const bool working = in_register || r.broken;
			add("near", "record", r.id.empty() ? r.mesh : r.id,
				(working ? "was in a register or close by when it crashed: " : "was on the stack close to the crash: ") + describe(r) + (r.broken ? "; " + NO_BASE : ""),
				working || !known ? record_steps(r) : Strs());  // one only on the stack says little beside a suspect that is part of the crash
		}
	}
	if (out.empty()) {  // nothing close: what is further out on the call stack
		for (size_t i = 0; i < probable.size(); i++) {
			// with only the game's start functions and its main loop outside it, a hook runs every frame, whatever crashes
			const auto outside = std::count_if(probable.begin() + i, probable.end(), [&](auto& f) { return f.module == a_crash.game; });
			if (is_mod(probable[i].module, a_crash) && out.size() < 3 && outside > 3) {
				add("far", "dll", probable[i].module, "was further out on the call stack" + source(a_crash, probable[i].index), {});
			}
		}
		const size_t own = first([&](auto& f) { return f.module != a_crash.game; });  // among the game's own calls
		for (const auto& raw : own ? own_stack(a_crash, own - 1) : Raws()) {
			if (const auto r = record(raw); r && r->deleted) {
				add("far", "record", !r->name.empty() ? r->name : !r->id.empty() ? r->id : r->mesh, "was on the stack of the calls that crashed: " + describe(*r), {});
				break;
			}
		}
		if (const auto far_files = files(a_crash.stack_values()); !far_files.empty()) {
			add("far", "file", far_files[0], "is a file name further out on the stack", file_steps(far_files[0]));
		}
	}
	const auto rank = [](const Suspect& s) { return s.strength == "direct" ? 0 : s.strength == "near" ? 1 : 2; };
	std::stable_sort(out.begin(), out.end(), [&](auto& x, auto& y) { return rank(x) < rank(y); });
	return out;
}

// ---------------------------------------------------------------- what failed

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
static string fault(const Crash& a_crash, const Trace& a_trace)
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

// ---------------------------------------------------------------- the whole

static const std::map<string, string> AREA{
	// the part of the game (game_system) -> the mods that touch it, the ones to test first
	{ "rendering (shaders, materials and textures)", "graphics mods: ENB, Community Shaders, and mesh or texture replacers" },
	{ "NPC pathfinding (navmesh)", "mods that change the place you were in or add NPCs there" },
	{ "AI detection (who notices whom)", "mods that change NPCs, stealth or combat AI" },
	{ "sound", "sound and music mods, and your Windows audio device" },
	{ "physics (Havok)", "physics and ragdoll mods, and mods that add objects where you were" },
	{ "animation (behaviour graphs)", "animation mods; run Pandora, Nemesis or FNIS again after any change to them" },
	{ "Papyrus scripts", "mods with scripts that you added or updated last" },
	{ "saving and loading", "the save itself: try an older one" },
	{ "the interface (menus)", "interface mods: HUD, menu and widget mods" },
	{ "actors (NPCs and creatures)", "mods that change the NPCs or creatures near you" },
	{ "cell loading", "mods that change the place you were entering" },
	{ "3D models (meshes and skeletons)", "mods that replace meshes, skeletons or bodies near you" },
};

// The suspects worth a step: up to two that are part of the crash, then nearby ones of different sorts, three in all.
static std::vector<Suspect> leads(const std::vector<Suspect>& a_who)
{
	std::vector<Suspect> out;
	Strs                 sorts;
	for (const auto& s : a_who) {
		if (s.strength == "direct" ? out.size() < 2 : s.strength == "near" && !s.steps.empty() && out.size() < 3 && !among(sorts, s.sort)) {
			out.push_back(s);
			if (s.strength == "near") {
				sorts.push_back(s.sort);
			}
		}
	}
	return out;
}

Told tell(const Crash& a_crash, const Trace& a_trace)
{
	Told out{ "", suspects(a_crash, a_trace), {} };
	auto& steps = out.steps;
	for (const auto& s : leads(out.who)) {
		for (size_t i = s.strength == "direct" || s.steps.empty() ? 0 : s.steps.size() - 1; i < s.steps.size(); i++) {
			add_new(steps, s.steps[i]);
		}
	}
	steps.resize(std::min<size_t>(6, steps.size()));
	if (a_crash.patched && std::none_of(out.who.begin(), out.who.end(), [](auto& s) { return s.strength == "direct"; })) {
		steps.insert(steps.begin(), "Check that every SKSE plugin is the build for Skyrim " + a_crash.name() +
										", starting with any you added or updated last. Installing the LeanCrashHelperNG plugin names the DLL at the next crash.");
	}
	Strs functions;
	for (size_t n = 0; n < a_trace.frames.size(); n++) {
		functions.push_back(a_trace.function(n));
	}
	auto area = in_mod(a_crash) ? string() : game_system(functions);  // a mod's own code has its own business there
	if (steps.empty() && re(R"(Total: 0\b)").search(section(a_crash.text, "PLUGINS"))) {
		steps.push_back("The game had no plugin file loaded when it crashed, not even Skyrim.esm. If it crashes this way at every start, check in your mod manager that the load order is "
						"there and no plugin misses a master, then turn off the mods with SKSE DLLs you added last.");
	}
	out.what = fault(a_crash, a_trace);
	if (!steps.empty()) {
		out.what += area.empty() ? "" : " It happened in " + area + ".";
		return out;
	}
	if (!area.empty()) {
		steps.push_back("It happened in " + area + ". Test these first: " + AREA.at(area) + ".");
	}
	Strs dlls, rest;
	for (const auto& s : out.who) {
		if (s.strength != "far") {
			continue;
		}
		if (s.sort == "dll") {
			dlls.push_back("<b>" + e(s.name) + "</b>");
		}
		rest.insert(rest.end(), s.steps.begin(), s.steps.end());
	}
	if (!dlls.empty()) {
		steps.push_back("These mods' DLLs were on the call stack when it crashed: " + join(dlls, ", ") + ". Check that each is up to date, then turn them off one at a time to test.");
	}
	steps.insert(steps.end(), rest.begin(), rest.end());
	steps.push_back("If you added, updated or removed a mod shortly before this, undo that first.");
	steps.push_back("If it crashes again, explain the new log too: with several logs in the folder the page ends with whether it is the same crash, and which mods changed just before it first happened.");
	return out;
}

string brief(const Told& a_told)
{
	auto       s = a_told.what;
	const auto lead = leads(a_told.who);
	for (const auto& x : lead) {
		if (!has(a_told.what, e(x.name)) || has(x.why, ", in ")) {
			s += " <b>" + e(x.name) + "</b> " + x.why + (x.strength == "near" ? " (a lead, not proof)." : ".");
		}
	}
	if (lead.empty()) {
		const string outer = "was further out on the call stack";
		bool         named_one = false;
		for (const auto& x : a_told.who) {
			if (x.strength != "far") {
				continue;
			}
			if (!x.why.starts_with(outer)) {
				s += " <b>" + e(x.name) + "</b> " + x.why + " (a weak lead).";
			} else if (!named_one) {
				s += " The closest mod on the call stack is <b>" + e(x.name) + "</b>" + x.why.substr(outer.size()) + ": a place to start, not proof.";
			}
			named_one = true;
		}
		s += named_one ? "" : " We found nothing in the log that ties it to one mod.";
	}
	s += " <b>What to do:</b>";
	for (size_t i = 0; i < a_told.steps.size(); i++) {
		s += format(" {}. {}", i + 1, a_told.steps[i]);
	}
	return s;
}
