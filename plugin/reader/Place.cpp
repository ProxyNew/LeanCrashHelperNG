#include "Reader.h"

const Strs REGS{ "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" };
const Strs ARGS{ "rcx", "rdx", "r8", "r9" };

static PlaceP make(Place::Kind a_kind, u64 a_at = 0, const string& a_name = "", const string& a_text = "")
{
	Place out;
	out.kind = a_kind;
	out.at = a_at;
	out.name = a_name;
	out.text = a_text;
	return std::make_shared<const Place>(out);
}

static PlaceP around(Place::Kind a_kind, std::vector<PlaceP> a_in, optional<int64_t> a_off = {})
{
	Place out;
	out.kind = a_kind;
	out.in = std::move(a_in);
	out.off = a_off;
	return std::make_shared<const Place>(out);
}

namespace
{
	// Reads what the kernel prints, from `i` on. Anything it cannot read throws.
	struct Reader
	{
		const string& s;
		size_t        i = 0;

		bool eat(std::string_view a_text)
		{
			const bool there = s.compare(std::min(i, s.size()), a_text.size(), a_text) == 0;
			i += there ? a_text.size() : 0;
			return there;
		}
		void need(std::string_view a_text)
		{
			if (!eat(a_text)) {
				throw std::runtime_error("not a place");
			}
		}
		string run(const char* a_chars)  // the characters from here that are among these, at least one
		{
			const size_t end = std::min(s.find_first_not_of(a_chars, i), s.size());
			if (end <= i) {
				throw std::runtime_error("not a place");
			}
			const auto out = s.substr(i, end - i);
			i = end;
			return out;
		}
		u64 number() { return hex(run("0123456789abcdef")); }

		PlaceP place()
		{
			const size_t from = i;
			if (eat("arg(")) {
				const auto name = run("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_+");
				need(")");
				return make(Place::kArg, 0, name);
			}
			if (eat("image ")) {
				return make(Place::kImage, number());
			}
			if (eat("image")) {
				return make(Place::kAnyImage);
			}
			if (eat("ret(")) {
				const u64 site = number();
				need(")");
				return make(Place::kRet, site);
			}
			if (eat("out(")) {
				const u64 site = number();
				need(",");
				const size_t close = s.find(')', i);
				const auto   text = s.substr(i, close - i);
				i = std::min(close, s.size());
				need(")");
				return make(Place::kOut, site, "", text);
			}
			if (eat("thread-local")) {
				return make(Place::kThread);
			}
			if (eat("[image ?]")) {
				return around(Place::kLoad, { make(Place::kImage) });
			}
			if (eat("[image ")) {
				const u64 at = number();
				if (eat("]")) {
					return around(Place::kLoad, { make(Place::kImage) }, static_cast<int64_t>(at));
				}
				i = from;  // an entry of a table in the image
			}
			if (eat("[")) {
				const auto p = place();
				const auto o = offset();
				need("]");
				return around(Place::kLoad, { p }, o);
			}
			if (eat("reach(")) {
				const auto p = place();
				need(")");
				return around(Place::kReach, { p });
			}
			need("(");
			std::vector<PlaceP> in;
			do {
				in.push_back(place());
			} while (eat(" or "));
			need(")");
			return around(Place::kOr, in);
		}

		optional<int64_t> offset()
		{
			if (eat("+?")) {
				return {};
			}
			if (eat("+0x")) {
				return static_cast<int64_t>(number());
			}
			return eat("-0x") ? -static_cast<int64_t>(number()) : 0;
		}
	};
}

Value parse_value(const string& a_text)
{
	try {
		Reader     r{ a_text };
		const auto p = r.place();
		const auto o = r.offset();
		if (r.i == a_text.size()) {
			return { p, o, "" };
		}
	} catch (const std::runtime_error&) {
	}
	return { nullptr, {}, a_text };
}

string key(const Place& a_place)
{
	string out = format("{}:{}:{}:{:x}:{}(", static_cast<int>(a_place.kind), a_place.name, a_place.text, a_place.at, a_place.off ? std::to_string(*a_place.off) : "?");
	for (const auto& p : a_place.in) {
		out += key(*p) + ",";
	}
	return out + ")";
}

bool has_kind(const Place& a_place, Place::Kind a_kind)
{
	return a_place.kind == a_kind || std::any_of(a_place.in.begin(), a_place.in.end(), [&](auto& p) { return has_kind(*p, a_kind); });
}

// The place with each argument replaced by what a_args says it was.
PlaceP subst(const PlaceP& p, const std::map<string, Value>& a_args)
{
	if (p->kind == Place::kArg) {
		const auto v = a_args.find(p->name);
		if (v == a_args.end() || !v->second.place) {
			return make(Place::kUnknownArg, 0, p->name, v == a_args.end() ? "not known" : v->second.text);
		}
		return v->second.off == 0 ? v->second.place : around(Place::kPlus, { v->second.place }, v->second.off);
	}
	if (p->in.empty()) {
		return p;
	}
	std::vector<PlaceP> in;
	for (const auto& x : p->in) {
		in.push_back(subst(x, a_args));
	}
	if (p->kind == Place::kLoad && in[0]->kind == Place::kPlus) {
		return around(Place::kLoad, in[0]->in, in[0]->off && p->off ? optional(*in[0]->off + *p->off) : optional<int64_t>());
	}
	return around(p->kind, in, p->off);
}

static string hexo(const optional<int64_t>& o) { return !o ? "+?" : *o >= 0 ? format("+{:#x}", *o) : format("-{:#x}", -*o); }

// A place in words, from its root outward.
static string words(const Place& p, const string& a_frame, const std::map<u64, string>& a_targets)
{
	const auto inner = [&] { return words(*p.in[0], a_frame, a_targets); };
	switch (p.kind) {
	case Place::kArg:
		return "argument " + p.name + " of " + a_frame;
	case Place::kImage:
		return format("global {:x}", p.at);
	case Place::kAnyImage:
		return "some global";
	case Place::kLoad:
		if (p.global()) {
			return p.off ? format("the pointer in global {:x}", *p.off) : "a pointer in a global";
		}
		return p.off ? "the pointer at " + hexo(p.off) + " of " + inner() : "a pointer at an unknown offset of " + inner();
	case Place::kReach:
		return "something reached from " + inner() + " through more loads";
	case Place::kOr:
		{
			Strs out;
			for (const auto& x : p.in) {
				out.push_back(words(*x, a_frame, a_targets));
			}
			return join(out, " or ");
		}
	case Place::kRet:
		return format("what the call at {:x}{} returned", p.at, a_targets.contains(p.at) ? a_targets.at(p.at) : "");
	case Place::kOut:
		return format("what the call at {:x} left in a local", p.at);
	case Place::kThread:
		return "the thread's thread-local block";
	case Place::kPlus:
		return inner() + " " + hexo(p.off);
	default:
		return "argument " + p.name + (p.text.starts_with("Sp(") ? ", the address of a local variable of the caller" : ", which the caller passed as: " + p.text);
	}
}

Strs sources(const Value& v, const string& a_frame, const std::map<u64, string>& a_targets)
{
	const auto base = words(*v.place, a_frame, a_targets);
	return split(!v.off ? "somewhere inside " + base : *v.off ? base + " " + hexo(v.off) : base, " or ");
}

const string* Vals::get(const Slot& a_slot) const
{
	const auto at = std::find_if(begin(), end(), [&](auto& x) { return x.first == a_slot; });
	return at == end() ? nullptr : &at->second;
}

void Vals::set(const Slot& a_slot, const string& a_value)
{
	const auto at = std::find_if(begin(), end(), [&](auto& x) { return x.first == a_slot; });
	if (at == end()) {
		emplace_back(a_slot, a_value);
	} else {
		at->second = a_value;
	}
}
