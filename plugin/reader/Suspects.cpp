// What the log ties to the crash: DLLs, scripts, records, models, files and saves, each sort with its own steps.
#include "Narrate.h"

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

optional<Record> record(const RawP& a_raw)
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

string describe(const Record& r)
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

const string NO_BASE =
	"the object has no base object: the record that says what it is (a lamp, a wall, an NPC) does not exist in this load order. "
	"Usual causes are a patch built for other versions of the mods it patches, or a removed mod whose objects another plugin still places";

// The mod DLL that called the outermost traced game function, when the value is an argument of that call; else "".
string handed(const Crash& a_crash, const Trace& a_trace, const Item& a_item)
{
	const auto& probable = a_crash.probable;
	const auto  game = std::find_if(probable.begin(), probable.end(), [&](auto& f) { return f.module == a_crash.game; });
	const auto  n = static_cast<size_t>(game - probable.begin()) + a_trace.frames.size();
	const bool  from_call = a_item.m + 1 == a_trace.frames.size() && a_item.w.place && (has_kind(*a_item.w.place, Place::kArg) || has_kind(*a_item.w.place, Place::kUnknownArg));
	return from_call && game != probable.end() && n < probable.size() && is_mod(probable[n].module, a_crash) ? probable[n].module : "";
}

Said item_words(const PlaceP& a_place, const Item& a_item, const Crash& a_crash, const Trace& a_trace)
{
	return say(a_place, a_item.live, *a_trace.names, [&](const Place& p) {
		const auto mod = p.kind == Place::kArg || p.kind == Place::kUnknownArg ? handed(a_crash, a_trace, a_item) : "";
		return mod.empty() ? "" : "what " + mod + " handed the game";
	});
}

// The object on the kernel's path whose place now holds an object of another kind.
optional<Reused> reused(const Item& a_item, const Crash& a_crash, const Names& a_names)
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
std::vector<Suspect> suspects(const Crash& a_crash, const Trace& a_trace)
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
