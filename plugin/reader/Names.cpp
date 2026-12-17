// Class fields, shared objects and function names in the game's own terms, from the table gamenames.py builds.
#include "Reader.h"

static const string BASE = "1.6.1170";  // the version whose class layouts the table holds

static std::vector<int> ver(const string& a_text)  // {1, 6, 640} from "1.6.640" or "SKSE::RUNTIME_SSE_1_6_640"
{
	std::vector<int> out;
	for (const auto& m : re(R"(\d+)").all(split(a_text, "RUNTIME_").back())) {
		out.push_back(atoi(m[0].c_str()));
	}
	return { out.end() - std::min<size_t>(3, out.size()), out.end() };
}

// Where a member that CommonLib places per runtime sits in a version, or none when that runtime has none.
static optional<u64> offset(const string& a_version, const Strs& r)
{
	const auto v = ver(a_version);
	const bool vr = a_version == "1.4.15", ae = !vr && v >= std::vector{ 1, 6, 317 };
	const auto n = [&](size_t k) -> optional<u64> { return strtoull(r.at(k).c_str(), nullptr, 0); };
	const auto none = optional<u64>();
	if (r[0] == "pair") {
		return vr ? n(2) : n(1);
	}
	if (r[0] == "gate") {
		return v < ver(r[1]) ? n(2) : n(3);
	}
	if (r[0] == "member") {
		return ae ? v < ver(r[1]) ? n(2) : n(4) : vr ? n(3) : n(2);
	}
	if (r[0] == "from") {
		return !vr && v >= ver(r[1]) ? n(2) : none;
	}
	if (r[0] == "aefrom") {
		return ae && v >= ver(r[1]) ? n(2) : none;
	}
	return (r[0] == "vr" ? vr : r[0] == "se" ? !vr : ae) ? n(1) : none;
}

Names::Names(const string& a_version, const string& a_table)
{
	std::vector<Strs> moved;
	for (const auto& line : lines(a_table)) {
		const auto r = split(line, "\t");
		if (r[0] == "F") {
			fields[r[1]].push_back({ std::stoull(r[2]), std::stoull(r[3]), r[4], r[5], r[6], r[7] });
		} else if (r[0] == "B") {
			if (r[2] == "1") {
				polymorphic.insert(r[1]);
			}
			auto& to = bases[r[1]] = {};
			for (const auto& b : split(r[3], ";")) {
				if (const size_t at = b.rfind('@'); at != string::npos) {
					to.emplace_back(b.substr(0, at), std::stoull(b.substr(at + 1)));
				}
			}
		} else if (r[0] == "G") {
			globals[hex(r[1])] = r[2];
		} else if (r[0] == "R") {
			moved.push_back(r);
		} else {
			funcs.try_emplace(hex(r[1]), r[2]);
		}
	}
	for (const auto& r : moved) {
		move(a_version, r);
	}
}

// Moves one member or base from 1.6.1170's place to the version's. a_row: "R", class, "B" or "S", type, name, rule.
void Names::move(const string& a_version, const Strs& a_row)
{
	const string &cls = a_row[1], &type = a_row[3], &name = a_row[4];
	const auto    rule = split(a_row[5], ",");
	const auto    old = offset(BASE, rule), now = offset(a_version, rule);
	if (a_row[2] == "B") {
		Bases group{ { type, 0 } };
		group.insert(group.end(), bases_of(type).begin(), bases_of(type).end());
		for (auto& [k, bs] : bases) {
			const auto found = std::find_if(bs.begin(), bs.end(), [&](auto& b) { return b.first == cls; });
			if (k != cls && found == bs.end()) {
				continue;
			}
			const u64 at = k == cls ? 0 : found->second;
			if (old) {
				std::erase_if(bs, [&](auto& b) { return std::any_of(group.begin(), group.end(), [&](auto& g) { return b.first == g.first && b.second == at + *old + g.second; }); });
			}
			if (now) {
				for (const auto& [b, off] : group) {
					bs.emplace_back(b, at + *now + off);
				}
			}
		}
		return;
	}
	const auto nested = fields.find(cls + "::" + type), plain = fields.find(type);
	const auto inner = nested != fields.end() ? nested->second : plain != fields.end() ? plain->second : std::vector<Field>();
	u64        size = inner.empty() ? 8 : 0;
	for (const auto& f : inner) {
		size = std::max(size, f.off + f.size);
	}
	auto& own = fields[cls];
	if (old && old != now) {  // 1.6.1170's copy of the member's fields, in place
		std::erase_if(own, [&](auto& f) { return *old <= f.off && f.off < *old + size; });
	}
	if (!now || old == now && !inner.empty()) {
		return;
	}
	for (auto f : inner) {  // flat, as the table has them
		f.off += *now;
		own.push_back(f);
	}
	if (inner.empty()) {
		own.push_back({ *now, size, lower(name.substr(0, 1)) + name.substr(1), type, type.ends_with('*') ? "ptr" : "value", pointee(type) });
	}
}

string Names::function(u64 a_rva) const
{
	const auto found = funcs.find(a_rva);
	if (found == funcs.end()) {
		return "";
	}
	auto n = rstrip(rstrip(found->second, '*'), '_');
	n = re(R"(::Func(\d+)$)").sub(n, [](const Match& m) { return "::virtual function " + m[1]; });
	n = re("::Unk_([0-9A-F]+)$").sub(n, [](const Match& m) { return format("::virtual function {}", hex(m[1])); });
	return re("::sub$").sub(n, [](auto&) { return " (unnamed function)"; });
}

const Names::Bases& Names::bases_of(const string& a_class) const
{
	static const Bases none;
	const auto         found = bases.find(a_class);
	return found == bases.end() ? none : found->second;
}

// The field that starts at a_off; looks through bases and nested structs.
optional<Field> Names::field(const string& a_class, int64_t a_off, int a_depth) const
{
	if (const auto own = fields.find(a_class); own != fields.end()) {
		for (const auto& f : own->second) {
			const auto o = static_cast<int64_t>(f.off);
			if (o <= a_off && a_off < o + static_cast<int64_t>(f.size) && f.kind == "value" && a_depth < 4) {  // a nested struct's own member, even at its start
				if (auto inner = field(f.type, a_off - o, a_depth + 1)) {
					inner->name = f.name + "." + inner->name;
					return inner;
				}
			}
			if (o == a_off) {
				return f;
			}
		}
	}
	for (const auto& [b, at] : bases_of(a_class)) {
		if (a_depth < 6 && static_cast<int64_t>(at) <= a_off) {
			if (auto found = field(b, a_off - static_cast<int64_t>(at), a_depth + 1)) {
				return found;
			}
		}
	}
	return {};
}

// The class and every class it is built on.
std::set<string> Names::kin(const string& a_class) const
{
	std::set<string> out{ a_class };
	for (const auto& [b, _] : bases_of(a_class)) {
		out.merge(kin(b));
	}
	return out;
}

// Whether an object of class a_have cannot be the object of class a_want that belongs there.
bool Names::foreign(const string& a_have, const string& a_want) const
{
	return fields.contains(a_have) && fields.contains(a_want) && !kin(a_have).contains(a_want) && !kin(a_want).contains(a_have);
}

// The base objects with a function table inside a class after its start. The log gives a pointer to one the whole's type.
std::vector<std::pair<u64, string>> Names::parts(const string& a_class, u64 a_at, int a_depth) const
{
	std::vector<std::pair<u64, string>> out;
	const auto                          add = [&](u64 a_off, const string& a_part, bool a_replace) {
        const auto there = std::find_if(out.begin(), out.end(), [&](auto& x) { return x.first == a_off; });
        if (there == out.end()) {
            out.emplace_back(a_off, a_part);
        } else if (a_replace) {
            there->second = a_part;
        }
	};
	for (const auto& [b, at] : bases_of(a_class)) {
		if (a_depth < 6) {
			for (const auto& [off, part] : parts(b, a_at + at, a_depth + 1)) {
				add(off, part, false);
			}
			if (a_at + at && poly(b)) {
				add(a_at + at, b, true);
			}
		}
	}
	return out;
}

// A logged pointer to an inner part, when the whole object's start is logged too, under the part's own class.
RawP Names::relabel(const RawP& a_raw, const std::set<std::pair<u64, string>>& a_whole) const
{
	const auto m = re(R"(\((\w+)\*\))").match(a_raw->rest);
	for (const auto& [off, part] : m ? parts(m[1]) : std::vector<std::pair<u64, string>>()) {
		if (a_whole.contains({ a_raw->v - off, a_raw->rest })) {
			return std::make_shared<Raw>(a_raw->v, "(" + part + "*) in " + m[1], a_raw->detail);
		}
	}
	return a_raw;
}

string Names::global(optional<int64_t> a_rva) const
{
	const auto found = a_rva ? globals.find(*a_rva) : globals.end();
	return found == globals.end() ? "" : found->second;
}

// A plain phrase for the game types a crash most often runs through; a type not listed shows by its own name.
static const std::pair<string, string> GLOSSARY[]{
	{ R"(PlayerCharacter$)", "the player" },
	{ R"((Actor|Character)$)", "an NPC or creature" },
	{ R"(TESObjectREFR$)", "a placed object in a cell" },
	{ R"(TESObjectCELL$)", "a cell" },
	{ R"(TESForm$)", "a record" },
	{ R"(ActorKnowledge$)", "what one actor knows about another, for detection" },
	{ R"(AIProcess$)", "an actor's AI state" },
	{ R"(NavMeshObstacleManager$)", "the manager of objects that block NPC paths" },
	{ R"(BSLightingShaderMaterial\w*$)", "a mesh's material: its textures and shader settings" },
	{ R"(NiSourceTexture$)", "a texture" },
	{ R"((BSXAudio2Audio|BSAudioManager|BSAudio)$)", "the game's sound system" },
	{ R"(\w*GameSound$)", "a playing sound" },
	{ R"((NiNode|BSFadeNode|NiAVObject)$)", "a node of a 3D model" },
	{ R"(\w*TriShape$)", "a mesh shape" },
	{ R"((hkp|bhk)\w+$)", "a physics object" },
	{ R"(BSScript::\w+$)", "part of the Papyrus script engine" },
};

// The game system a crash is in, from the class names along its path and its functions.
static const std::pair<string, string> SYSTEMS[]{
	{ R"(BSLightingShader|BSShader|BSBatchRenderer|BSGraphics|Material|NiSourceTexture|BSRender)", "rendering (shaders, materials and textures)" },
	{ R"(NavMesh|Navmesh|Pathing|PathingRequest)", "NPC pathfinding (navmesh)" },
	{ R"(ActorKnowledge|Detection)", "AI detection (who notices whom)" },
	{ R"(XAudio|BSAudio|BSSound|GameSound|Sound)", "sound" },
	{ R"(\bhkp|\bbhk|Havok)", "physics (Havok)" },
	{ R"(\bhkb|Animation|BShkb|Behavior)", "animation (behaviour graphs)" },
	{ R"(BSScript|Papyrus|VirtualMachine)", "Papyrus scripts" },
	{ R"(SaveLoad|BGSSave|BGSLoad)", "saving and loading" },
	{ R"(GFx|Scaleform|Menu\b|UI\b)", "the interface (menus)" },
	{ R"(AIProcess|HighProcess|Actor|Character)", "actors (NPCs and creatures)" },
	{ R"(TESObjectCELL|GridCell|TESWorldSpace)", "cell loading" },
	{ R"(NiNode|NiAVObject|BSFadeNode|TriShape|NiSkin)", "3D models (meshes and skeletons)" },
};

template <class T>
static string first_of(const T& a_table, const string& a_text)
{
	const auto found = std::find_if(std::begin(a_table), std::end(a_table), [&](auto& x) { return re(x.first).search(a_text); });
	return found == std::end(a_table) ? "" : found->second;
}

string phrase(const string& a_class) { return first_of(GLOSSARY, a_class); }
string game_system(const Strs& a_names) { return first_of(SYSTEMS, join(a_names, " ")); }
string array_elem(const string& a_type) { return re(R"(BS(?:TArray|TSmallArray|ScrapArray)<(.+?)(?:, [\w:<>]+Allocator\w*<?\d*>?)?>$)").match(a_type)[1]; }

string pointee(const string& a_type)
{
	const auto smart = re(R"((?:NiPointer|BSTSmartPointer<|hkRefPtr)<?(.+?)(?:, \w+)?>$)").match(a_type);
	return smart ? smart[1] : re(R"((?:const )?([\w:]+(?:<.+>)?) \*$)").match(a_type)[1];
}
