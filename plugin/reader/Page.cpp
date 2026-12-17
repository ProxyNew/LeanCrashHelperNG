// The crash explained for a person, as one HTML page in the game's and the modder's terms. Crash Logger's values are
// described, the kernel's path is told with the game's class and field names, and the records come from the log itself.
#include "Reader.h"

#include <cmath>

static string e(const string& a_text) { return escape(a_text); }

// ---------------------------------------------------------------- values

static string looks(u64 v, const Crash& a_crash)  // what a 64-bit value looks like, for a person
{
	if (v == 0) {
		return "null (0): there is no object here";
	}
	if (v < 0x10000) {
		return format("a small number ({}), not an address", v);
	}
	char bytes[8];
	memcpy(bytes, &v, 8);
	const auto printable = [&](int n) { return std::all_of(bytes, bytes + n, [](char c) { return c >= 32 && c < 127; }); };
	float      f[2];
	memcpy(f, &v, 8);
	const auto size = [](float x) { return std::abs(static_cast<double>(x)); };
	if (v < 1ull << 32 && printable(4)) {
		return "text ('" + string(bytes, 4) + "'), not an address";
	}
	if (v < 1ull << 32 && (v & 0xFFFF) == 0 && 1e-4 < size(f[0]) && size(f[0]) < 1e7) {  // a round 4-byte float such as 1.0 (0x3F800000)
		return format("the number {:g} with a decimal point (a 4-byte float), not an address", f[0]);
	}
	if (a_crash.in_image(v)) {
		return "an address inside the game's executable (code or a global)";
	}
	if (v < 0x0000800000000000) {
		return "a normal-looking address";
	}
	const auto fill = [](u64 x) { return x == 0xDDDDDDDD || x == 0xFEEEFEEE || x == 0xCDCDCDCD || x == 0xBAADF00D || x == 0xDEADBEEF; };
	if (fill(v >> 32) && fill(v & 0xFFFFFFFF)) {
		return "a fill pattern that marks freed or never-set memory";
	}
	if (std::all_of(f, f + 2, [&](float x) { return x == 0 || 1e-4 < size(x) && size(x) < 1e6; })) {
		return format("two numbers with a decimal point ({:g} and {:g}), not an address", f[0], f[1]);
	}
	return printable(8) ? "text ('" + string(bytes, 8) + "'), not an address" : "not a valid address: the memory held something other than a pointer";
}

static string number(u64 v)
{
	const auto n = v < 1ull << 32 ? static_cast<int64_t>(static_cast<int32_t>(v)) : static_cast<int64_t>(v);
	return n < 0 ? std::to_string(n) + ": a negative number, which is never a valid index or count" : std::to_string(v);
}

static string logged_type(const RawP& a_raw)  // the class Crash Logger read from a live value's type data, or ""
{
	const auto t = a_raw ? strip(re(R"(\(([^)]*)\))").match(a_raw->rest)[1]) : "";
	const auto name = strip(rstrip(re("^`anonymous namespace'::").sub(t, [](auto&) { return ""; }), '*'));
	return among(Strs{ "void", "size_t", "char", "int", "float" }, name) ? "" : name;
}

static Strs record_plugins(const RawP& a_raw)  // every plugin that edits a record Crash Logger printed under a value, the winning one last
{
	Strs files;
	for (const auto& d : own_lines(a_raw)) {
		if (const auto m = re("Modified by: (.+)$").match(d)) {
			Strs chain;
			for (const auto& x : split(m[1], "->")) {
				chain.push_back(strip(x));
			}
			return chain;
		}
		if (const auto m = re(R"re(File: "([^"]+\.es[mpl])")re").match(d); m && files.empty()) {
			files.push_back(m[1]);
		}
	}
	return files;
}

static string friendly(const string& a_class)
{
	const auto p = phrase(a_class);
	return p.empty() ? a_class : a_class + " (" + p + ")";
}

static string one(const string& a_class) { return a_class.empty() ? "an object" : a(friendly(a_class)); }

static string value_html(const RawP& a_raw, const Crash& a_crash, bool a_integer = false)
{
	if (!a_raw) {
		return "";
	}
	const auto t = logged_type(a_raw);
	string     out = format("<div class=\"val\">Value in the log: <code>{:#x}</code>", a_raw->v) +
	             (!t.empty() ? ", " + e(friendly(t)) : ": " + e(a_integer ? number(a_raw->v) : looks(a_raw->v, a_crash))) + "</div>";
	int kept = 0;
	for (const auto& d : a_raw->detail) {
		const auto line = strip(d);
		if (re("Name:|Full Name:|EditorID:|FormID:|FormType:|File:|Modified by:").match(line) && kept++ < 7 && !line.starts_with("Modified by")) {
			out += "<div class=\"rec\">" + e(line) + "</div>";
		}
	}
	if (const auto chain = record_plugins(a_raw); !chain.empty()) {
		out += "<div class=\"rec\">The game uses the version from <b>" + e(chain.back()) + "</b>" +
		       (chain.back() == chain.front() ? "" : " (the record comes from " + e(chain.front()) + (chain.size() > 2 ? format(", edited by {} plugins", chain.size()) : "") + ")") + ".</div>";
	}
	return out;
}

// ---------------------------------------------------------------- the path in game terms

struct Step
{
	string text;
	RawP   raw;
	string from;  // the class the step reads from
};

// The kernel's chain as steps a modder can read: which object, which field, what it holds.
static std::vector<Step> game_path(const Path& a_path, const Names& a_names, const string& a_function)
{
	enum
	{
		kUnknown,
		kObject,
		kList,
		kTable
	} mode;
	string      cur = logged_type(a_path.live), text;
	const auto& root = *a_path.root;
	if (root.kind == Place::kLoad) {
		const auto cls = a_names.global(root.off);
		cur = cls.empty() ? cur : cls;
		text = !cls.empty() ? "The game's " + e(friendly(cls)) + ": one shared object the game keeps at a fixed place." :
		       root.off     ? format("A value the game keeps at a fixed place (global {:x}).", *root.off) :
		                      "A global value.";
	} else if (root.kind == Place::kArg) {
		text = (cur.empty() ? "A value" : upper_first(e(one(cur)))) + " that " + e(a_function) + " was given to work on.";
	} else {
		text = root.kind == Place::kImage || root.kind == Place::kAnyImage ? "A table the game keeps at a fixed place." :
		       root.kind == Place::kThread                                 ? "The running thread's own data." :
		                                                                     "A value " + e(a_function) + " got from another function.";
	}
	std::vector<Step> steps{ { text, a_path.live, "" } };
	mode = cur.empty() ? kUnknown : kObject;
	for (const auto& [off, raw] : a_path.loads) {
		const auto from = cur;
		const auto at = off ? format("+{:#x}", *off) : "";
		auto       next = kUnknown;
		string     cls;
		if (mode == kObject && off) {
			const auto f = a_names.field(cur, *off);
			const auto elem = f ? array_elem(f->type) : "";
			if (f && !f->pointer() && elem.empty() && !a_names.parts(cur).empty()) {
				text = "It reads a field at " + at + " of the " + e(cur) + ", or of a part inside it: the log does not tell which.";
			} else if (f) {
				const auto inner = pointee(f->pointee), type = f->pointee.empty() ? pointee(f->type) : f->pointee;
				const auto field = "<b>" + e(f->name) + "</b> of the " + e(cur);
				if (f->kind == "ptr" && !inner.empty()) {  // a pointer to an array of pointers (NiTArray storage)
					text = "It reads " + field + ": the storage of a list of " + e(friendly(inner)) + ".";
					next = kList;
					cls = f->pointee;
				} else if (f->pointer()) {
					text = "It reads " + field + ", which points to " + e(one(type)) + ".";
					next = kObject;
					cls = type;
				} else if (!elem.empty()) {
					text = "It reads the list " + field + ": a list of " + e(friendly(pointee(elem).empty() ? elem : pointee(elem))) + ".";
					next = kList;
					cls = elem;
				} else {
					text = "It reads " + field + " as a pointer, but CommonLib says that field holds " + e(f->type) + ", not a pointer.";
				}
			} else if (*off == 0 && a_names.poly(cur)) {
				text = "It reads the " + e(cur) + "'s function table (vtable): every game object starts with the address of one.";
				next = kTable;
				cls = cur;
			} else {
				text = "It reads a field at " + at + " of the " + e(cur) + " that CommonLib does not name.";
			}
		} else if (mode == kList) {
			cls = pointee(cur);
			text = "It takes one entry of that list: " + (cls.empty() ? "an element" : e(one(cls))) + ".";
			next = cls.empty() ? kUnknown : kObject;
		} else if (mode == kObject) {
			text = "It reads an entry of the " + e(cur) + " at a position the code computes (an element of an array).";
		} else if (mode == kTable) {
			text = off ? format("It reads entry {} of that function table.", *off / 8) : "It reads an entry of that function table.";
		} else {
			text = off ? "It reads the pointer at " + at + " of that." : "It reads an entry at a position the code computes.";
		}
		if (const auto t = logged_type(raw); !t.empty()) {  // the log names the real class, which may be a subclass of CommonLib's
			next = kObject;
			cls = t;
		}
		steps.push_back({ text, raw, from });
		mode = next;
		cur = cls;
	}
	return steps;
}

// ---------------------------------------------------------------- the page

static const string CSS = R"(body{font:15px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;color:#222}
h1{font-size:1.5rem}h2{font-size:1.15rem;margin-top:2rem;border-bottom:1px solid #ddd}h3{font-size:1rem}
.verdict{background:#fff4e5;border-left:4px solid #e8890c;padding:.8rem 1rem;font-size:1.05rem}
.val{color:#555;font-size:.9rem;margin:.2rem 0 .6rem}.rec{color:#444;font-size:.85rem;margin-left:1rem}
.tech{color:#999;font-size:.8rem}code{background:#f3f3f3;padding:0 .2rem}table{border-collapse:collapse}
td,th{padding:.15rem .6rem;border-bottom:1px solid #eee;text-align:left;font-size:.9rem}
pre{background:#f6f6f6;padding:.8rem;overflow-x:auto;font-size:.8rem}.muted{color:#777})";

static string items_html(const Strs& a_items)
{
	string out;
	for (const auto& x : a_items) {
		out += "<li>" + x + "</li>";
	}
	return out;
}

static string bold_list(const Strs& a_names, const string& a_by)
{
	Strs out;
	for (const auto& x : a_names) {
		out.push_back("<b>" + e(x) + "</b>");
	}
	return join(out, a_by);
}

// The top of every page: what happened, what points where and how strongly, and what to do.
static string verdict_html(const Told& a_told, const Strs& a_said)
{
	Strs who;
	for (const auto& s : a_told.who) {
		who.push_back("<b>" + e(s.name) + "</b> " + s.why + ". <span class=muted>" +
					  (s.strength == "direct" ? "Part of the crash itself" : s.strength == "near" ? "Nearby, a lead and not proof" : "A weak lead") + ".</span>");
	}
	return "<div class=\"verdict\"><b>In short:</b> " + a_told.what + "</div>" + (who.empty() ? "" : "<h2>What it points to</h2><ul>" + items_html(who) + "</ul>") +
	       "<h2>What to do</h2><ol>" + items_html(a_told.steps) + "</ol><h2>The kernel's direct answer</h2><pre>" + e(join(a_said, "\n")) + "</pre>" +
	       (has(a_said[0], " = ") ? "<p class=muted>Where the failing value came from, word for word as the kernel read it from the game's code; the text above is our reading of it and of "
									"the log. arg(rcx) is what the caller passed in rcx, [x+0x40] is what memory held at x+0x40, [image n] is the game's own variable at n, ret(n) and out(n) "
									"are what the call at n gave back, +? is an entry of a list, Sp is the stack, K(n) the number n, and I or 'made from' a number it does not follow. "
									"'Checked' means the kernel worked out everything that function can do.</p>" :
									"");
}

// Where the failing value came from, a section per register.
static string item_html(const Item& it, const std::vector<Step>& a_steps, const Crash& a_crash, const Trace& a_trace, const string& a_function)
{
	const auto role = it.role == "address"  ? "the address the crashing instruction used" :
	                  it.role == "index"    ? "the index into it" :
	                  it.role == "function" ? "the function it called" :
	                  it.role == "table"    ? "the function table the call went through" :
	                                          "a value the game passed into " + a_crash.module.value_or("other code");
	string     out = "\n<h2>Where " + e(role) + " came from</h2>\n";
	Strs       list;
	if (!a_steps.empty()) {
		for (const auto& s : a_steps) {
			list.push_back(s.text + value_html(s.raw, a_crash));
		}
		return out + "<ol>" + items_html(list) + "</ol>" + (it.raw == a_steps.back().raw ? "" : value_html(it.raw, a_crash));
	}
	if (it.w.place && it.role != "index") {
		for (const auto& x : sources(it.w, a_function, a_trace.targets)) {
			list.push_back(e(x));
		}
		return out + "<p>The kernel found more than one possible source and cannot tell which one it was:</p><ul>" + items_html(list) + "</ul>" + value_html(it.raw, a_crash);
	}
	return out + (it.raw ? "<p>A number, not a pointer; the kernel does not trace where numbers are computed.</p>" + value_html(it.raw, a_crash, true) :
						   "<p class=muted>The kernel could not follow this value back to an object.</p>");
}

// Records Crash Logger found near the crash.
static string records_html(const Crash& a_crash)
{
	Strs rows;
	for (const auto& m : re(R"re((?m)^\t\S+: \(([^)]+)\)\s*(?:"([^"]*)")?\s*(?:\[(0x[0-9A-F]+)\])?\s*(?:\("([^"]+)"\))?)re").all(section(a_crash.text, "POSSIBLE RELEVANT OBJECTS"))) {
		if (!m[3].empty() || !m[2].empty()) {
			add_new(rows, "<tr><td>" + e(friendly(rstrip(m[1], '*'))) + "</td><td>" + e(m[2]) + "</td><td>" + e(m[3]) + "</td><td>" + e(m[4]) + "</td></tr>\n");
		}
	}
	rows.resize(std::min<size_t>(12, rows.size()));
	return rows.empty() ? "" : "<p>Records and objects Crash Logger found nearby (they may or may not be involved):</p><table><tr><th>What</th><th>Name</th><th>Form ID</th><th>Plugin</th></tr>\n" +
	                               join(rows, "") + "</table>\n";
}

// What the kernel's answer adds below the verdict.
static string trace_html(const Crash& a_crash, const Trace& a_trace)
{
	const auto& frames = a_trace.frames;
	Strs        fn, area, names;
	for (size_t n = 0; n < frames.size(); n++) {
		const auto name = a_trace.function(n);
		fn.push_back(name.empty() ? format("function {:x}", frames[n].function) : name);
		names.push_back(e(fn.back()));
	}
	std::vector<std::vector<Step>> paths;
	Raws                           on_path;
	for (const auto& it : a_trace.items) {
		paths.push_back(it.path ? game_path(*it.path, *a_trace.names, fn[it.m]) : std::vector<Step>());
		for (const auto& s : paths.back()) {
			area.push_back(s.from);
			if (s.raw) {
				on_path.push_back(s.raw);
			}
		}
	}
	area.insert(area.end(), fn.begin(), fn.end());

	string     out = "\n<h2>What the game was doing</h2><ul>\n";
	const auto system = game_system(area);
	out += system.empty() ? "" : "<li>The part of the game it happened in: <b>" + e(system) + "</b>.</li>\n";
	const auto did = a_crash.access ? a_crash.access->first : "";
	const auto act = did == "read" ? "reading memory" : did == "write" ? "writing memory" : did == "execute" ? "running code" : "running";
	const auto here = "<b>" + names[0] + "</b>";
	out += !a_crash.module  ? format("<li>The game jumped to address <code>{:#x}</code>, where there is no code, from {}.</li>", a_crash.offset, here) :
	       a_trace.at_fault ? "<li>It crashed in the game's own code, in " + here + ", while " + act + ".</li>" :
	                          "<li>It crashed inside <b>" + e(*a_crash.module) + "</b> while " + act + ". The game code that called into it is " + here + ".</li>";
	if (names.size() > 1) {
		names.resize(std::min<size_t>(6, names.size()));
		out += "\n<li>How the game got there (innermost first): " + join(names, " &larr; ") + "</li>";
	}
	out += "\n</ul>";

	for (size_t i = 0; i < paths.size(); i++) {
		const auto& it = a_trace.items[i];
		out += it.role == "argument" && !it.path ? "" : item_html(it, paths[i], a_crash, a_trace, fn[it.m]);
	}

	out += "\n<h2>Mods and records near the crash</h2>\n";
	Strs dlls, editors, unproven;
	for (const auto& f : a_crash.probable) {
		if (is_mod(f.module, a_crash)) {
			add_new(dlls, f.module);
		}
	}
	for (const auto& h : a_crash.hooks) {
		out += format("<p>At the crash, <b>{}</b> had changed the game's code at {}+{:X} on the call stack into a {}-byte {} into itself (recorded by the LeanCrashHelperNG plugin).</p>\n",
			e(h.into), e(h.module), h.offset, h.size, e(h.kind));
	}
	out += "<p>SKSE plugins and other DLLs on the call stack: " + (dlls.empty() ? "none" : bold_list(dlls, ", ")) + ".</p>\n";
	for (const auto& raw : on_path) {
		for (const auto& x : record_plugins(raw)) {
			add_new(editors, x);
		}
	}
	out += editors.empty() ? "" : "<p>Plugins that edit the records on the crash path (last one wins): " + bold_list(editors, " &rarr; ") + ".</p>\n";
	out += records_html(a_crash);

	const auto lined = std::count_if(frames.begin(), frames.end(), [](auto& f) { return f.rsp.has_value(); });
	out += format("<h2>How sure is this</h2><ul>\n<li>The steps are read from the game's code by the EffectMap kernel; the values are the log's. "
				  "{} of {} game functions on the call stack matched the logged stack.</li>\n",
		lined, frames.size());
	std::set<size_t> used{ 0 };
	for (const auto& it : a_trace.items) {
		used.insert(it.hops.begin(), it.hops.end());
	}
	for (const size_t n : used) {
		if (frames[n].answer.refused || frames[n].answer.unknown) {
			unproven.push_back(fn[n]);
		}
	}
	out += unproven.empty() ? "" : "<li>Not fully proven yet: " + e(join(unproven, ", ")) + ". The path shown is one the code takes; an unchecked call there could also have changed the value.</li>\n";
	return out + "<li>The kernel assumes objects stay alive while used, so it shows where a bad value was read, not who broke it.</li>\n"
				 "<li>Field, class and function names come from CommonLibSSE-NG, which is community reverse engineering and can be wrong.</li></ul>\n";
}

string write_page(const File& a_page, const Crash& a_crash, const Trace& a_trace)
{
	const auto told = tell(a_crash, a_trace);
	if (!a_page.empty()) {
		write_file(a_page, "<!doctype html><meta charset=utf-8><title>Skyrim crash explained</title><style>" + CSS + "</style>\n<h1>Skyrim crash explained</h1>\n<p class=muted>" +
							   e(*a_crash.exception) + " in Skyrim " + e(a_crash.name()) +
							   ". Built from a Crash Logger SSE log by LeanCrashHelperNG.</p>\n" + verdict_html(told, direct(a_crash, a_trace)) +
							   (a_trace.frames.empty() ? "" : trace_html(a_crash, a_trace)));
	}
	return untag(brief(told));
}
