// A player's crash logs read together: how often this crash happened, and what changed in the mod list when it began or stopped.
//
// Crashes at the same place (module and offset) are one kind. A change next to a kind's start is a lead, not proof: the logs
// show only crashes, not the sessions in between.
#include "Reader.h"

struct Log
{
	string           time, site, what;
	std::set<string> plugins, dlls;  // empty when the log lacks the list (a cut-off log)
};

static optional<Log> read(const File& a_path)
{
	const Crash crash(log_text(a_path));
	if (!crash.exception) {
		return {};
	}
	Log        out;
	const auto name = utf8(a_path.filename());
	const auto m = re(R"(crash-(\d{4}-\d\d-\d\d)-(\d\d)-(\d\d)-(\d\d))").search(name);
	out.time = re(R"((?m)^CRASH TIME: (\S+ \S+))").search(crash.text)[1];
	out.time = !out.time.empty() ? out.time : m ? m[1] + " " + m[2] + ":" + m[3] + ":" + m[4] : name;
	out.site = crash.module ? format("{}+{:X}", *crash.module, crash.offset) : format("{:#x}", crash.offset);
	out.what = *crash.exception + " at " + out.site + ": " + crash.insn;
	for (const auto& x : re(R"((?m)^\t\[[ 0-9A-F:]+\]\s+(\S.*?)\s*$)").all(section(crash.text, "PLUGINS"))) {
		out.plugins.insert(x[1]);
	}
	for (const auto& x : re(R"((?im)^\t(\S.*?\.dll)\b)").all(section(crash.text, "SKSE PLUGINS"))) {
		out.dlls.insert(x[1]);
	}
	return out;
}

// What one log's lists have that the other's do not, from the lists both have, as "<word> a, b and 3 more"; or "".
static string extra(const string& a_word, const Log& a_log, const Log& a_other)
{
	Strs out;
	for (const auto list : { &Log::plugins, &Log::dlls }) {
		for (const auto& x : (a_log.*list).empty() || (a_other.*list).empty() ? std::set<string>() : a_log.*list) {
			if (!(a_other.*list).contains(x)) {
				out.push_back(x);
			}
		}
	}
	const size_t more = out.size() > 8 ? out.size() - 8 : 0;
	out.resize(out.size() - more);
	return out.empty() ? "" : a_word + " " + join(out, ", ") + (more ? format(" and {} more", more) : "");
}

static string both(const string& a_first, const string& a_second) { return a_first + (a_first.empty() || a_second.empty() ? "" : "; ") + a_second; }

void add_history(const File& a_page, const File& a_log)
{
	std::vector<Log> logs;
	for (const auto& file : std::filesystem::directory_iterator(a_log.parent_path())) {
		const auto name = lower(utf8(file.path().filename()));
		if (name.starts_with("crash-") && name.ends_with(".log")) {
			if (const auto log = read(file.path())) {
				logs.push_back(*log);
			}
		}
	}
	std::stable_sort(logs.begin(), logs.end(), [](auto& x, auto& y) { return x.time < y.time; });
	const auto          this_one = read(a_log);
	if (!this_one) {
		return;
	}
	std::set<string>    sites;
	std::vector<size_t> same;
	for (size_t i = 0; i < logs.size(); i++) {
		sites.insert(logs[i].site);
		if (logs[i].site == this_one->site) {
			same.push_back(i);
		}
	}
	if (same.empty() || logs.size() < 2) {
		return;
	}
	const size_t first = same.front(), last = same.back();
	auto out = format("{} crashes from {} to {}, {} different places.\n\n{} x {}\n  first {}, last {}", logs.size(), logs.front().time, logs.back().time, sites.size(), same.size(),
		logs[first].what, logs[first].time, logs[last].time);
	if (first > 0) {
		const auto changed = both(extra("added", logs[first], logs[first - 1]), extra("removed", logs[first - 1], logs[first]));
		out += changed.empty() ? "\n  no plugin or SKSE DLL changed just before its first crash" : "\n  changed just before its first crash: " + changed;
	}
	if (last + 1 < logs.size()) {
		const auto changed = both(extra("removed", logs[last], logs[last + 1]), extra("added", logs[last + 1], logs[last]));
		out += changed.empty() ? "" : "\n  it stopped after: " + changed;
	}
	write_file(a_page, "<h2>This crash among your other crash logs</h2><p>A change listed here is a lead, not proof.</p><pre style=\"white-space:pre-wrap\">" + escape(out) + "</pre>", true);
}
