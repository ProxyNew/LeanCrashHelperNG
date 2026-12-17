// Joins the kernel's statements on each game function frame by frame, into a path from the bad value back to where it came
// from, and puts the live values and types of the log beside them.
#include "Reader.h"

static bool is_pointer(const RawP& a_raw) { return a_raw && a_raw->rest.starts_with("(") && !a_raw->rest.starts_with("(size_t"); }

// The registers of an instruction's memory operand, as "address" or "index"; for a call through a register, that register as
// the "function". The log's registers and the kernel's tell the address from the index when the instruction does not.
Operands operand_regs(const string& a_insn, const Regs& a_held, const Vals& a_vals)
{
	const auto m = re(R"(\[([^\]]+)\])").search(a_insn);
	if (!m) {
		if (re("rep stos").match(a_insn)) {  // fills the memory at rdi
			return { { "rdi", "address" } };
		}
		const auto call = re(R"((?:call|jmp)\s+(r\w+)$)").match(strip(a_insn));
		return among(REGS, call[1]) ? Operands{ { call[1], "function" } } : Operands();
	}
	if (const auto two = re(R"((r\w+)\+(r\w+)\*1)").full(split(split(m[1], "+0x")[0], "-0x")[0])) {  // with no scale either can be the address
		const auto traced = [&](const string& r) {
			const auto v = a_vals.get(r);
			return v && parse_value(*v).place;
		};
		const auto logged = [&](const string& r) {
			return std::any_of(a_held.begin(), a_held.end(), [&](auto& x) { return x.first == r && is_pointer(x.second); });
		};
		bool first = traced(two[1]), second = traced(two[2]);
		if (first == second) {
			first = logged(two[1]);
			second = logged(two[2]);
		}
		if (second && !first) {
			return { { two[1], "index" }, { two[2], "address" } };
		}
	}
	Operands out;
	for (const auto& r : re(R"(\b(r\w+)\b(\s*\*)?)").all(m[1])) {
		if (among(REGS, r[1])) {
			out.emplace_back(r[1], r.has(2) ? "index" : "address");
		}
	}
	if (out.size() == 2) {
		out[1].second = "index";
	}
	return out;
}

// The kernel's own words on the registers that failed, one line per function from the crash outwards, unchanged.
Strs direct(const Crash& a_crash, const Trace& a_trace)
{
	if (a_crash.patched) {
		return { "No answer: the code that ran is not the code in the game's file, which is what the kernel reads." };
	}
	Strs        out, passed;
	const auto& frames = a_trace.frames;
	for (const auto& it : a_trace.items) {
		if (it.role == "argument") {
			passed.push_back(it.reg + " = " + *frames[0].vals.get(it.reg));
			continue;
		}
		auto regs = Strs{ it.reg };
		auto steps = it.hops;
		steps.insert(steps.begin(), 0);
		for (const size_t n : steps) {
			const auto& fr = frames[n];
			Strs        said;
			for (const auto& r : regs) {
				if (const auto v = fr.vals.get(r)) {
					said.push_back(r + " = " + *v);
				}
			}
			if (said.empty()) {
				break;
			}
			const auto all = join(said, ", ");
			out.push_back(format("{} {}+{:X}: {}   ({}){}", n ? "  called from" : a_crash.in_game() ? "at" : "the call at", a_crash.game, fr.site, all,
				fr.answer.refused ? "not fully checked" : fr.answer.unknown ? "checked, but it calls a function not known" : "checked",
				n == 0 && it.raw ? format("   the log: {:#x}", it.raw->v) : ""));
			regs.clear();
			for (const auto& r : REGS) {
				if (re("(?:arg\\(|entry )" + r + "\\b").search(all)) {
					regs.push_back(r);
				}
			}
		}
	}
	if (out.empty() && !passed.empty()) {  // it crashed in another DLL: what the game handed over is all the game's code can tell
		out.push_back(format("the game's last call before the crash, at {}+{:X}, passed: {}", a_crash.game, frames[0].site, join(passed, ", ")));
	}
	if (out.empty()) {
		out.push_back("No answer: " + (!a_crash.unanswered.empty() ? a_crash.unanswered : !frames.empty() && frames[0].vals.empty() ? "the kernel could not work out this function." : "the failing instruction uses no value the kernel follows."));
	}
	return out;
}

static Strs answer(const File& a_page, const Crash& a_crash, const Trace& a_trace)
{
	const auto where = a_crash.module ? format("{}+{:X}", *a_crash.module, a_crash.offset) : format("{:#x} (in no module)", a_crash.offset);
	Strs       out{ *a_crash.exception + " at " + where + ": " + a_crash.insn + (a_crash.access ? "; it tried to " + a_crash.access->first + " " + a_crash.access->second : ""),
        write_page(a_page, a_crash, a_trace), "", "The kernel's direct answer:" };
	const auto said = direct(a_crash, a_trace);
	out.insert(out.end(), said.begin(), said.end());
	return out;
}

// The answer when the kernel has nothing to trace: the verdict the log alone supports, else why there is none.
static Strs from_log(Crash& a_crash, const File& a_page, const string& a_why)
{
	if (a_crash.in_game() && a_crash.offset == 0) {
		return { "Not explained: " + a_why };
	}
	a_crash.unanswered = a_why;
	return answer(a_page, a_crash, {});
}

// Whether the game's code was changed in memory: the instruction the log shows is not the game's own there.
static bool patched(const Crash& a_crash, Index& a_index, u64 a_function)
{
	if (a_crash.insn.empty() && !re(R"(\+[0-9A-Fa-f]+(?: -> \S+)?\t[a-z])").search(section(a_crash.text, "CALL STACK") + section(a_crash.text, "PROBABLE CALL STACK"))) {
		return false;  // this Crash Logger version prints no instructions at all
	}
	const auto own = a_index.last_insn(a_function, a_crash.offset + 1);  // the game's own instruction covering the fault
	const auto name = [](const string& a_insn) { return re(R"(\S+)").search(a_insn)[0]; };
	return own && (own->at != a_crash.offset || a_crash.insn.empty() || name(own->text) != name(a_crash.insn));
}

// Whether something may have run between the caller's call and the function a_inner, so that the values the caller passed are
// not known to be the ones it got: the game's own call goes elsewhere (a hook, or a jump onwards), or a DLL changed that call
// or the function's first bytes. A call through a pointer cannot be checked.
static bool broken(const Crash& a_crash, Index& a_index, u64 a_inner, const Frame& a_caller)
{
	if (const auto m = re("call 0x14([0-9a-f]{7})$").match(a_caller.insn); m && a_index.owner(hex(m[1])) != a_inner) {
		const auto to = a_index.owner(hex(m[1]));
		const auto first = to ? a_index.last_insn(*to, hex(m[1]) + 1) : optional<Insn>();
		const auto jump = first ? re("jmp 0x14([0-9a-f]{7})$").match(first->text) : Match();
		if (!jump || hex(jump[1]) != a_inner) {
			return true;
		}
	}
	return std::any_of(a_crash.hooks.begin(), a_crash.hooks.end(), [&](auto& h) {
		return h.module == a_crash.game && (a_inner <= h.offset && h.offset < a_inner + 16 || h.offset <= a_caller.site && a_caller.site < h.offset + h.size);
	});
}

struct Lifted
{
	Value               v;
	size_t              frame;
	std::vector<size_t> steps;
};

// A value of frame n, rewritten frame by frame into the terms of the outermost frame it can reach.
static Lifted lift(Value v, const std::vector<Frame>& a_frames, size_t n)
{
	Lifted out;
	while (n + 1 < a_frames.size() && a_frames[n + 1].depth && !a_frames[n].cut) {
		const auto& caller = a_frames[n + 1].vals;
		if (!v.place && v.text.starts_with("entry ")) {
			const auto found = caller.get(v.text.substr(6));
			v = parse_value(found ? *found : "?");
		} else if (v.place && has_kind(*v.place, Place::kArg)) {
			std::map<string, Value> args;
			for (const auto& r : ARGS) {
				if (const auto found = caller.get(r)) {
					args[r] = parse_value(*found);
				}
			}
			for (u64 x = 0x28; x < 0x88; x += 8) {  // a stack argument at entry+x is the caller's slot at x-8 before the call
				if (const auto found = caller.get(Slot{ "", x - 8 })) {
					args[format("stk+{:x}", x)] = parse_value(*found);
				}
			}
			const auto p = subst(v.place, args);
			v = p->kind == Place::kPlus ? Value{ p->in[0], p->off && v.off ? optional(*p->off + *v.off) : optional<int64_t>(), "" } : Value{ p, v.off, "" };
		} else {
			break;
		}
		out.steps.push_back(++n);
	}
	out.v = v;
	out.frame = n;
	return out;
}

// A pointer as its root and the loads after it, or none when it is no plain chain.
static optional<Path> chain(const Value& v, const Known& a_live)
{
	std::vector<PlaceP> loads;
	PlaceP              p = v.place;
	for (; p && p->kind == Place::kLoad && !p->global(); p = p->in[0]) {
		loads.insert(loads.begin(), p);
	}
	if (!p || p->kind == Place::kReach || p->kind == Place::kOr || p->kind == Place::kPlus || p->kind == Place::kUnknownArg) {
		return {};
	}
	Path out{ p, a_live(p), {} };
	for (const auto& q : loads) {
		out.loads.emplace_back(q->off, a_live(q));
	}
	return out;
}

static void trace_items(Crash& a_crash, Trace& a_trace)
{
	const auto& frames = a_trace.frames;
	const auto  id = [](size_t a_frame, const Place& a_place) { return format("{} {}", a_frame, key(a_place)); };
	// every live value the log shows, under the term it has in the outermost frame it lifts to
	auto known = std::make_shared<std::map<string, RawP>>();
	for (size_t n = 0; n < frames.size(); n++) {
		const auto& fr = frames[n];
		const auto  learn = [&](const string& v, const RawP& a_raw) {
            const auto up = lift(parse_value(v), frames, n);
            if (up.v.place && up.v.off == 0) {
                known->try_emplace(id(up.frame, *up.v.place), a_raw);
            }
		};
		for (const auto& [r, raw] : fr.live) {
			if (const auto v = fr.vals.get(r)) {
				learn(*v, raw);
			}
		}
		for (const auto& [slot, v] : fr.rsp ? fr.vals : Vals()) {
			if (slot.reg.empty() && a_crash.stack.contains(*fr.rsp + slot.off)) {
				learn(v, a_crash.stack[*fr.rsp + slot.off]);
			}
		}
	}
	Operands regs;
	if (a_trace.at_fault) {
		regs = a_crash.operands = operand_regs(a_crash.insn, a_crash.regs, frames[0].vals);
	} else {  // the pointer the call went through, then the arguments it passed
		regs = operand_regs(frames[0].insn);
		for (auto& [_, role] : regs) {
			role = role == "address" ? "table" : role;
		}
		for (const auto& r : ARGS) {
			if (std::none_of(regs.begin(), regs.end(), [&](auto& x) { return x.first == r; })) {
				regs.emplace_back(r, "argument");
			}
		}
	}
	for (const auto& [r, role] : regs) {
		const auto v = frames[0].vals.get(r);
		if (!v) {
			continue;
		}
		const auto up = lift(parse_value(*v), frames, 0);
		Item       it{ r, role, a_trace.at_fault ? a_crash.reg(r) : nullptr, up.v, up.frame, up.steps, nullptr, {}, {} };
		const auto logged = [known, id, m = up.frame](const PlaceP& p) {
			const auto found = known->find(id(m, *p));
			return found == known->end() ? nullptr : found->second;
		};
		it.live = logged;
		if (const auto memory = a_crash.memory) {
			it.live = [memory, logged](const PlaceP& p) {  // what the log does not show, worked out from the saved memory
				const auto raw = logged(p);
				const auto a = raw ? optional<u64>() : memory->address(p, logged);
				return a ? memory->describe(*a) : raw;
			};
			if (it.w.place && it.w.off && it.raw) {
				it.w.place = memory->settle(it.w.place, it.raw->v - *it.w.off, logged);
				if (it.w.place->kind == Place::kLoad && it.w.place->off) {  // the place itself, not the log's value for it
					const auto a = memory->address(it.w.place->in[0], logged);
					it.now = a ? memory->read(*a + *it.w.place->off) : optional<u64>();
				}
			}
		}
		it.path = chain(it.w, it.live);
		a_trace.items.push_back(it);
	}
}

static Strs explain(Crash& a_crash, const File& a_page, const File& a_data)
{
	if (!a_crash.exception) {
		return { "Not explained: the log has no 'Unhandled exception' line." };
	}
	if (a_crash.thrower) {  // nothing for the kernel to trace: the module that threw is the answer
		return from_log(a_crash, a_page, "the game was stopped by an error a program threw, so there is no failing value to follow.");
	}
	Index index(a_data, a_crash.version);
	if (index.names.empty()) {
		return from_log(a_crash, a_page, "the data file for Skyrim " + a_crash.name() + " is not installed" + (index.versions.empty() ? "" : " (found: " + join(index.versions, ", ") + ")") + ". If the mod page has one for that version, install it beside LeanCrashHelperNG.exe.");
	}
	const auto first = std::find_if(a_crash.frames.begin(), a_crash.frames.end(), [&](auto& f) { return f.probable && f.module == a_crash.game; });
	if (first == a_crash.frames.end() || !a_crash.base) {
		return from_log(a_crash, a_page, "no probable frame of the call stack is in " + a_crash.game + ".");
	}
	const Names names(a_crash.version, index.names);
	Trace       trace;
	trace.names = &names;
	trace.at_fault = first == a_crash.frames.begin() && a_crash.in_game();
	std::set<std::pair<u64, string>> whole;
	for (const auto& raw : a_crash.reg_values() + a_crash.stack_values()) {
		whole.emplace(raw->v, raw->rest);
	}
	const auto better = [&](RawP& a_raw) {
		if (a_crash.memory && a_crash.memory->class_at(a_raw->v)) {  // the object's own function table says what it is, and whether a pointer is to its start
			const auto own = a_crash.memory->describe(a_raw->v);
			a_raw = std::make_shared<Raw>(a_raw->v, own->rest, is_record(a_raw) ? a_raw->detail : own->detail);
		}
		a_raw = names.relabel(a_raw, whole);
	};
	if (a_crash.memory) {
		a_crash.memory->names = &names;
		a_crash.memory->index = &index;
	}
	for (auto& [_, raw] : a_crash.regs) {
		better(raw);
	}
	for (auto& [_, raw] : a_crash.stack) {
		better(raw);
	}
	auto& frames = trace.frames;  // the run of probable game frames from the first
	for (auto f = first; f != a_crash.frames.end() && f->probable && f->module == a_crash.game; ++f) {
		const auto owner = index.owner(f->offset);
		const bool here = f == first && trace.at_fault;
		const auto call = owner && !here ? index.last_insn(*owner, f->offset) : optional<Insn>();  // the one that ends at the return address
		if (!owner || !here && (!call || !call->text.starts_with("call"))) {
			break;
		}
		Frame frame;
		frame.function = *owner;
		frame.ret = f->offset;
		frame.site = here ? f->offset : call->at;
		frame.insn = here ? a_crash.insn : call->text;
		frames.push_back(frame);
	}
	if (frames.empty()) {
		return from_log(a_crash, a_page, "the first game frame's return address does not follow a call the kernel can decode.");
	}
	for (size_t n = 0; n + 1 < frames.size(); n++) {
		frames[n].cut = broken(a_crash, index, frames[n].function, frames[n + 1]);
	}
	a_crash.in_data = a_crash.in_game() && !index.in_code(a_crash.offset);
	a_crash.patched = trace.at_fault && !a_crash.in_data && patched(a_crash, index, frames[0].function);
	std::vector<u64> functions;
	std::set<u64>    sites;
	for (const auto& fr : frames) {
		functions.push_back(fr.function);
		sites.insert(fr.site);
	}
	std::map<u64, Index::Answer> answers;
	const auto                   got = index.states(functions, sites, answers);
	for (const auto& [_, state] : got) {  // name the callee of each call whose result is used
		for (const auto& [slot, v] : state.vals) {
			for (const auto& m : has(v, "ret(") ? re(R"(ret\(([0-9a-f]+)\))").all(v) : std::vector<Match>()) {
				const u64  site = hex(m[1]);
				const auto owner = index.owner(site);
				const auto insn = owner && !trace.targets.contains(site) ? index.last_insn(*owner, site + 1) : optional<Insn>();
				if (insn && insn->text.starts_with("call ")) {
					trace.targets[site] = " (of " + re(R"(0x14([0-9a-f]{7})\b)").sub(insn->text.substr(5), [](const Match& x) { return format("{:x}", hex(x[1])); }) + ")";
				}
			}
		}
	}
	// each frame's stack pointer as an offset into the log's STACK section, while the return addresses line up there
	for (size_t n = 0; n < frames.size(); n++) {
		auto& fr = frames[n];
		if (const auto state = got.find(fr.site); state != got.end()) {
			fr.depth = state->second.depth;
			fr.vals = state->second.vals;
		}
		fr.answer = answers[fr.function];
		if (n == 0) {  // outside the game, the first game frame begins above the slot that holds its return address
			const auto ret = std::find_if(a_crash.stack.begin(), a_crash.stack.end(), [&](auto& x) { return x.second->v == *a_crash.base + fr.ret; });
			fr.rsp = trace.at_fault ? 0 : ret == a_crash.stack.end() ? optional<u64>() : ret->first + 8;
			fr.live = trace.at_fault ? a_crash.regs : Regs();
			continue;
		}
		const auto& inner = frames[n - 1];
		if (!inner.rsp || !inner.depth) {
			continue;
		}
		const auto slot = a_crash.stack.find(*inner.rsp + *inner.depth);
		if (slot == a_crash.stack.end() || slot->second->v != *a_crash.base + fr.ret) {
			continue;
		}
		fr.rsp = *inner.rsp + *inner.depth + 8;
		for (const auto& [at, v] : inner.vals) {  // what the callee saved of the caller's registers
			const auto saved = at.reg.empty() && v.starts_with("entry ") ? a_crash.stack.find(*inner.rsp + at.off) : a_crash.stack.end();
			if (saved != a_crash.stack.end()) {
				std::erase_if(fr.live, [&](auto& x) { return x.first == v.substr(6); });
				fr.live.emplace_back(v.substr(6), saved->second);
			}
		}
	}
	trace_items(a_crash, trace);
	return answer(a_page, a_crash, trace);
}

// The hooks the plugin found on the call stack at this crash, when its report beside the log is for the same fault.
static std::vector<Hook> hooks_beside(const File& a_log, const Crash& a_crash)
{
	std::vector<Hook> out;
	const auto        path = a_log.parent_path() / "LeanCrashHelperNG-hooks.txt";
	const auto        text = std::filesystem::exists(path) ? log_text(path) : "";
	const auto        m = re(R"((?m)^exception \w+ at (.+)\+([0-9A-F]+)$)").search(text);
	if (m && a_crash.module == m[1] && a_crash.offset == hex(m[2])) {
		for (const auto& h : re(R"((?m)^hook (.+?)\+([0-9A-F]+) (\d+) (\w+) (.+?)(?: through \w+)?$)").all(text)) {
			out.push_back({ h[1], hex(h[2]), std::stoull(h[3]), h[4], split(h[5], "+")[0] });
		}
	}
	return out;
}

// The memory the plugin saved at this crash, or none.
static std::shared_ptr<Memory> memory_beside(const File& a_log, const Crash& a_crash)
{
	try {
		const auto found = std::make_shared<Memory>(read_file(a_log.parent_path() / "LeanCrashHelperNG-memory.bin"));
		return found->fits(a_crash) ? found : nullptr;
	} catch (const std::exception&) {
		return nullptr;
	}
}

Strs explain_file(const File& a_log, const File& a_page, const File& a_data)
{
	Crash crash(log_text(a_log));
	crash.hooks = hooks_beside(a_log, crash);
	crash.memory = memory_beside(a_log, crash);
	return explain(crash, a_page, a_data);
}
