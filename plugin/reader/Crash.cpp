#include "Reader.h"

// The log with the tabs back that a paste turned into spaces or dropped; trainwreck indents with spaces itself.
static string with_tabs(string text)
{
	const auto& tabbed = re(R"((?m)^\t\S)");
	if (tabbed.search(text)) {
		return text;
	}
	text = re("(?m)^(?: {4})+").sub(text, [](const Match& m) { return string(m[0].size() / 4, '\t'); });
	if (tabbed.search(text)) {
		return text;
	}
	string title;
	auto   all = lines(text);
	for (auto& line : all) {
		if (const auto m = re(R"(([A-Z][A-Z ]+[A-Z])(?: \(.*\))?:\s*$)").match(line)) {
			title = m[1];
		} else if (!title.empty() && !strip(line).empty()) {
			const bool detail = title == "REGISTERS" && !re(R"([A-Z0-9]{2,3}\s+0x)").match(line) || title == "STACK" && !line.starts_with("[RSP+");
			line = (detail ? "\t\t" : "\t") + line;
		}
	}
	return join(all, "\n") + "\n";
}

// A log of the crash logger trainwreck laid out the way Crash Logger does it; any other text as it is.
static string as_crash_logger(string text)
{
	if (!re("(?m)^trainwreck v").search(text)) {
		return text;
	}
	text = re(R"(\n(?:[ \t]*\n)+)").sub(text, [](auto&) { return "\n"; });  // pasted logs can have every line end twice
	text = replaced(text, "SCRIPT EXTENDER PLUGINS:", "SKSE PLUGINS:");
	text = re(R"((?m)^\t(\S.*)\n\t\tAddress: (0x\w+))").sub(text, [](const Match& m) { return "\t" + m[1] + " " + m[2]; });
	// the frame, its function; then its source line, and its instruction as MASM writes it
	text = re(R"((?m)^(\t\[\d+ *\] 0x\w+ +\S[^\n]*?\+[0-9A-F]+)(?: (.*))?\n(?:\t\t\[(.+)\]\n)?(?:\t\t(.+)\n)?)").sub(text, [](const Match& m) {
		const auto insn = re(R"(\b0*([0-9A-F]+)h\b)").sub(re(R"(,(?=\S))").sub(m[4], [](auto&) { return ", "; }), [](const Match& n) { return "0x" + n[1]; });
		return m[1] + "\t" + insn + (m[3].empty() ? "" : " |  " + m[3] + " " + (m.has(2) ? m[2] : "?")) + "\n";
	});
	const auto first = re(R"((?m)^\t\[0 *\] (0x\w+) [^\t\n]*\t([^|\n]*))").search(text);
	return !first ? text : re("(?m)^(Unhandled exception .*at " + first[1] + R"( \S[^\n]*?\+[0-9A-F]+).*$)").sub(text, [&](const Match& m) { return m[1] + "\t" + strip(first[2]); });
}

string section(const string& a_text, const string& a_title)
{
	return re("(?ms)^" + quoted(a_title) + R"(.*?:\s*$(.*?)(?=^\S|\z))").search(a_text)[1];
}

// Lines "<key> 0x<value> <rest>" of a section, each with the deeper-indented lines under it.
static std::vector<std::pair<string, std::shared_ptr<Raw>>> entries(const string& a_body, const string& a_key)
{
	std::vector<std::pair<string, std::shared_ptr<Raw>>> out;
	const auto&                                          entry = re("^\\t" + a_key + R"(\s+(0x[0-9A-Fa-f]+)\s*(.*)$)");
	for (const auto& line : lines(a_body)) {
		if (const auto m = entry.match(line)) {
			out.emplace_back(m[1], std::make_shared<Raw>(hex(m[2]), strip(m[3]), Strs()));
		} else if (!out.empty() && line.starts_with("\t\t") && !strip(line).empty()) {
			out.back().second->detail.push_back(rstrip(line.substr(2)));  // indentation kept: deeper lines describe a record it refers to
		}
	}
	return out;
}

Crash::Crash(const string& a_text) :
	text(as_crash_logger(with_tabs(a_text)))
{
	const auto v = re(R"((?m)^.?Skyrim ?(SE|SSE|VR) v([\d.]+))").search(text);  // some pasted logs have a stray character in front
	version = v[2];
	game = v[1] == "VR" ? "SkyrimVR.exe" : "SkyrimSE.exe";
	const auto stop = re(R"re((?m)^Unhandled exception (?:"([^"]+)" )?at 0x([0-9A-Fa-f]+)(?: (\S[^\t|]*?\.(?i:dll|exe))\+([0-9A-Fa-f]+))?[ \t]*(.*)$)re").search(text);
	if (stop) {
		exception = stop.has(1) ? stop[1] : "an exception";
		module = stop.groups[3];
		offset = hex(stop.has(4) ? stop[4] : stop[2]);
		insn = strip(split(stop[5], " | ")[0]);
	}
	// a C++ exception nobody caught: parameter 0 is MSVC's marker, parameter 3 the base of the module that threw it
	std::map<string, string> parameters;
	for (const auto& m : re(R"((?m)^\s*Parameter\[(\d)\]: 0x([0-9A-Fa-f]+))").all(text)) {
		parameters[m[1]] = m[2];
	}
	if (hex(parameters["0"]) == 0x19930520 && parameters.contains("3")) {
		const u64 threw = hex(parameters["3"]);
		for (const auto& m : re(R"((?m)^\t(.+?)\s+0x([0-9A-Fa-f]+)\s*$)").all(section(text, "MODULES"))) {
			if (!thrower && hex(m[2]) == threw) {
				thrower = m[1];
			}
		}
		if (!thrower) {  // a log cut short has no module list, but places in the modules
			for (const auto& m : re(R"(0x([0-9A-Fa-f]+)[ \t]+(?:\(void\* -> )?(\S[^\t\n|>]*?\.(?i:dll|exe))\+([0-9A-Fa-f]+))").all(text)) {
				if (!thrower && hex(m[1]) - hex(m[3]) == threw) {
					thrower = m[2];
				}
			}
		}
		thrower = thrower.value_or("an unknown module");
	}
	if (const auto m = re(R"((?m)^Access Violation: Tried to (\w+) memory at (0x[0-9A-Fa-f]+))").search(text)) {
		access = { m[1], m[2] };
	}
	auto calls = section(text, "CALL STACK");
	calls = calls.empty() ? section(text, "PROBABLE CALL STACK") : calls;  // older versions: probable frames only
	for (const auto& m : re(R"((?m)^\s*\[\s*(\d+)\s*\](?:\[([PS])\])?[ \t]+(0x[0-9A-Fa-f]+)[ \t]+(\S[^\t\n|]*?\.(?i:dll|exe))\+([0-9A-Fa-f]+))").all(calls)) {
		frames.push_back({ atoi(m[1].c_str()), m[2] != "S", m[4], hex(m[5]) });
		if (m[4] == game) {
			base = hex(m[3]) - hex(m[5]);
		}
	}
	const auto sure = [&] {
		probable = frames;
		std::erase_if(probable, [](auto& f) { return !f.probable; });
	};
	sure();
	if (!stop.has(1) && probable.size() > 2 && lower(probable[0].module) == "kernelbase.dll" && lower(probable[1].module).starts_with("vcruntime") && !thrower) {
		thrower = probable[2].module;  // an older log without the code: RaiseException, called by the C++ throw
	}
	if (exception == "C++ Exception" && !thrower) {  // newer logs name it, and not always with its parameters
		const auto from = std::find_if(probable.begin(), probable.end(), [](auto& f) { return !re("(?i)^(kernelbase|ntdll|ucrtbase|vcruntime|msvcp).*\\.dll$").match(f.module); });
		thrower = from == probable.end() ? "an unknown module" : from->module;
	}
	if (exception == "EXCEPTION_BREAKPOINT" && module && module != game) {  // DebugBreak is Windows' own, so the caller is meant
		const auto caller = std::find_if(probable.begin(), probable.end(), [](auto& f) { return !re("(?i)^(kernelbase|kernel32|ntdll|ucrtbase\\w*)\\.dll$").match(f.module); });
		thrower = caller == probable.end() ? module : caller->module;
		gave_up = true;
	}
	for (const auto& [name, raw] : entries(section(text, "REGISTERS"), "([A-Z0-9]{2,3})")) {
		const auto at = std::find_if(regs.begin(), regs.end(), [&](auto& r) { return r.first == lower(name); });
		if (at == regs.end()) {
			regs.emplace_back(lower(name), raw);
		} else {
			at->second = raw;
		}
	}
	for (const auto& [off, raw] : entries(section(text, "STACK"), R"(\[RSP\+([0-9A-F]+)\s*\])")) {
		stack[hex(off)] = raw;
	}
	const auto& logger = re(R"((?i)^(crashlogger\w*|trainwreck)\.dll$)");
	if (!frames.empty() && logger.match(frames[0].module)) {  // the logger lost the crash and lists its own work on it
		// other crash handlers may have called it: all that ran since Windows (ntdll) reported the crash goes
		const auto in_ntdll = [](auto& f) { return lower(f.module) == "ntdll.dll"; };
		if (const auto reported = std::find_if(frames.begin(), frames.end(), in_ntdll); reported != frames.end()) {
			frames.erase(frames.begin(), std::find_if_not(reported, frames.end(), in_ntdll));
		}
		std::erase_if(frames, [&](auto& f) { return logger.match(f.module) || re(R"((?i)(kernelbase|kernel32|ntdll)\.dll$)").match(f.module); });
		const auto m = stack.contains(0) ? re(R"(\(void\* -> (\S.*?\.(?i:dll|exe))\+([0-9A-Fa-f]+))").match(stack[0]->rest) : Match();
		if (m && !module) {  // a call to a bad address leaves the caller's return address on top of the stack
			frames.insert(frames.begin(), LogFrame{ 0, true, m[1], hex(m[2]) });
			base = m[1] == game ? stack[0]->v - hex(m[2]) : base;
		}
		sure();
	}
}

RawP Crash::reg(const string& a_name) const
{
	const auto at = std::find_if(regs.begin(), regs.end(), [&](auto& r) { return r.first == a_name; });
	return at == regs.end() ? nullptr : at->second;
}

Raws Crash::reg_values() const
{
	Raws out;
	for (const auto& [_, raw] : regs) {
		out.push_back(raw);
	}
	return out;
}

Raws Crash::stack_values() const
{
	Raws out;
	for (const auto& [_, raw] : stack) {
		out.push_back(raw);
	}
	return out;
}

Raws operator+(Raws a_left, const Raws& a_right)
{
	a_left.insert(a_left.end(), a_right.begin(), a_right.end());
	return a_left;
}
