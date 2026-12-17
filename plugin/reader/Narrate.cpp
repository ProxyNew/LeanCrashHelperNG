// Any crash in words a player can use: what failed, where the bad value came from, what was involved, what to do.
//
// There is no list of known crashes here. Each part is a complete translation of one input: every exception and place the
// processor can stop at (fault), every 64-bit value (kind), every term the kernel prints (say), and every sort of thing a
// log can tie to the crash (suspects), each sort with its own steps. A crash nobody has seen before is put together from
// the same parts. A suspect is "direct" when it is the failing code or supplied or holds the failing value, "near" when the
// functions that crashed were only working with it or were called by it, "far" when it was only further out on the call stack.
#include "Narrate.h"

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
