// What the log and the kernel hold, in words: the kind of a module, of any 64-bit value, and of any place the kernel prints.
#include "Narrate.h"

#include <cmath>

bool is_driver(const string& a_module) { return !!re(R"((?i)^(nv\w+|amd\w+|ati\w+|igd\w+|ig\w+icd\w*|vulkan-1|openvr_api|vrclient\w*)\.dll$)").match(a_module); }
bool is_allocator(const string& a_module) { return !!re(R"((?i)^(tbbmalloc\w*|mimalloc\w*|jemalloc\w*|rpmalloc\w*)\.dll$)").match(a_module); }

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

bool in_mod(const Crash& a_crash) { return is_mod(a_crash.module.value_or(""), a_crash); }

// ---------------------------------------------------------------- a value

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

Kind kind(u64 v, const Crash& a_crash)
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

string named(const string& a_class)  // a class for a player: the plain phrase when there is one, with the game's own name
{
	const auto p = phrase(a_class);
	return p.empty() ? a_class + " object" : p + " (" + a_class + ")";
}

string typed(const RawP& a_raw)  // the class the log shows for a live value, or ""
{
	const auto t = a_raw ? re(R"(\(([^)]*)\))").match(a_raw->rest)[1] : "";
	const auto name = strip(rstrip(re("^`anonymous namespace'::").sub(t, [](auto&) { return ""; }), '*'));
	return re(R"([A-Za-z_][\w:]*)").full(name) && !among(Strs{ "void", "size_t", "char", "int", "float" }, name) ? name : "";
}

string whole(const RawP& a_raw)  // the class of the object a live value points to or into (Names::relabel marks a pointer to an inner part)
{
	const auto m = a_raw ? re(R"(\(\w+\*\) in (\w+)$)").match(a_raw->rest) : Match();
	return m ? m[1] : typed(a_raw);
}

static string inside(const string& a_holder) { return a_holder.empty() || a_holder.starts_with("something inside ") ? a_holder : "something inside " + a_holder; }

// Any place the kernel prints. a_root gives the words for its root.
Said say(const PlaceP& p, const Known& a_live, const Names& a_names, const std::function<string(const Place&)>& a_root)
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
