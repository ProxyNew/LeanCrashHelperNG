"""Game-side names for a crash: class fields, singletons and function names in the game's own terms.

Build once for 1.6.1170 from EffectMap's CommonLibSSE-NG tables (GPL-3.0, so the result stays in cache/ and is not
shipped):  python -I gamenames.py <EffectMap out/commonlib> <unpacked SkyrimSE.exe 1.6.1170> <CommonLibSSE-NG include>
The include folder gives the members and bases CommonLib places per runtime (its RUNTIME_DATA and RUNTIME_CAST
accessors and RelocateMember calls); Names(version) puts them at that version's offset.
then carry it to another version:  python -I gamenames.py carry <version> <map.tsv>
map.tsv: one row per matched item, "<AE ID or -> <1.6.1170 RVA> <the version's RVA>" (hex RVAs, tab-separated), from
a function and data matcher such as CreationKitMcp's version_map. Class layouts are taken as 1.6.1170's.
"""
import gzip
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = "1.6.1170"
SE_IDS = ("1.5.97", "1.4.15")  # logs that give SE Address Library IDs, which the AE names file does not use


def table(version):
    return os.path.join(HERE, "cache", version, "game-names.tsv.gz")
RENAME = os.path.join(HERE, "cache", "skyrimae.rename")
RENAME_URL = "https://raw.githubusercontent.com/meh321/AddressLibraryDatabase/main/skyrimae.rename"


def rows(path):
    with open(path, encoding="utf-8") as f:
        head = f.readline().rstrip("\n").split("\t")
        for line in f:
            yield dict(zip(head, line.rstrip("\n").split("\t")))


def short(cls):
    return re.sub(r"\bRE::", "", cls)


ACCESSOR = re.compile(r"\b((?:RUNTIME|VR|SE|AE)_[A-Z_]*ACCESSOR[A-Z_]*)\(([^;]*?)\)\s*;")
HANDWRITTEN = re.compile(r"\b(\w+)\(\)\s*(?:const\s*)?(?:noexcept\s*)?\{[^{}]*?RelocateMember(IfNewer)?<([^;]*?)>\(([^;]*?)\)\s*;")
# macro -> (kind, rule, index of the first rule argument); a rule's arguments are the version gate and offsets
FORMS = {"RUNTIME_DATA_ACCESSOR": ("S", "pair", 1), "RUNTIME_DATA_ACCESSOR_EX": ("S", "pair", 2),
         "RUNTIME_DATA_ACCESSOR_VERSIONED": ("S", "gate", 1), "RUNTIME_DATA_ACCESSOR_VERSIONED_EX": ("S", "gate", 2),
         "RUNTIME_DATA_ACCESSOR_VERSIONED_OPTIONAL_EX": ("S", "from", 2), "VR_RUNTIME_DATA_ACCESSOR": ("S", "vr", 2),
         "VR_ONLY_POINTER_ACCESSOR": ("S", "vr", 2), "SE_ONLY_POINTER_ACCESSOR": ("S", "se", 2),
         "AE_ONLY_POINTER_ACCESSOR": ("S", "ae", 2), "AE_ONLY_POINTER_ACCESSOR_VERSIONED": ("S", "aefrom", 2),
         "RUNTIME_MEMBER_ACCESSOR_VERSIONED": ("S", "member", 2), "RUNTIME_CAST_ACCESSOR": ("B", "pair", 2),
         "RUNTIME_CAST_ACCESSOR_VERSIONED": ("B", "gate", 2), "RUNTIME_CAST_ACCESSOR_VERSIONED_VR": ("B", "member", 2)}


def ver(text):
    """(1, 6, 640) from '1.6.640' or 'SKSE::RUNTIME_SSE_1_6_640'."""
    return tuple(int(x) for x in re.findall(r"\d+", text.split("RUNTIME_")[-1])[-3:])


def offset(version, rule):
    """Where a per-runtime member sits in version (a 'x.y.z' text), or None when that runtime has none."""
    r = rule.split(",")
    v, vr = ver(version), version == "1.4.15"
    ae = not vr and v >= (1, 6, 317)
    n = lambda k: int(r[k], 0)
    if r[0] == "pair":
        return n(2) if vr else n(1)
    if r[0] == "gate":
        return n(2) if v < ver(r[1]) else n(3)
    if r[0] == "member":
        return (n(2) if v < ver(r[1]) else n(4)) if ae else n(3) if vr else n(2)
    if r[0] == "from":
        return n(2) if not vr and v >= ver(r[1]) else None
    if r[0] == "aefrom":
        return n(2) if ae and v >= ver(r[1]) else None
    return n(1) if {"vr": vr, "se": not vr, "ae": ae}[r[0]] else None


def relocated(src, include):
    """One R row per member or base CommonLib places per runtime: (class, kind, type, name, rule)."""
    out = []
    for r in rows(os.path.join(src, "relocated.tsv")):
        f = os.path.join(include, r["header"].split(":")[0])
        if not os.path.exists(f):
            continue
        text, cls = open(f, encoding="utf-8", errors="replace").read(), short(r["class"])
        for m in ACCESSOR.finditer(text):
            a = [x.strip() for x in m[2].split(",")]
            form = FORMS.get(m[1])
            func = a[1] if form and form[2] == 2 else "GetRuntimeData"
            if form and a[0] == r["type"] and func == r["accessor"]:
                rule = ",".join([form[1]] + a[form[2]:])
                out.append(("R", cls, form[0], short(a[0]), re.sub(r"^(Get|As)", "", func), rule))
                break
        else:
            for m in HANDWRITTEN.finditer(text):
                a = [x.strip() for x in m[4].split(",")]
                if m[1] == r["accessor"]:
                    rule = ("gate," + a[0] + "," + ",".join(a[2:])) if m[2] else "pair," + ",".join(a[1:] if len(a) > 2 else a[1:] * 2)
                    out.append(("R", cls, "S", short(m[3]), re.sub(r"^(Get|As)", "", m[1]), rule))
                    break
    good = []
    for row in out:  # offsets must be numbers (a few use named constants)
        try:
            offset("1.6.1170", row[5]), offset("1.5.97", row[5]), offset("1.4.15", row[5])
            good.append(row)
        except (ValueError, IndexError):
            pass
    return good


def build(src, exe, include):
    """Fields (F), bases (B), per-runtime members (R), what a global holds (G) and function names (N), one row each."""
    img = open(exe, "rb").read()
    pe = struct.unpack_from("<I", img, 0x3C)[0]
    nsec, optsize = struct.unpack_from("<H", img, pe + 6)[0], struct.unpack_from("<H", img, pe + 20)[0]
    secs = [struct.unpack_from("<IIII", img, pe + 24 + optsize + 40 * i + 8) for i in range(nsec)]  # vsize, va, rawsize, raw
    base = struct.unpack_from("<Q", img, pe + 24 + 24)[0]

    def qword(rva):
        for vsize, va, _, raw in secs:
            if va <= rva < va + vsize:
                return struct.unpack_from("<Q", img, raw + rva - va)[0]
        return None

    out = []
    for r in rows(os.path.join(src, "classes.tsv")):
        out.append(("B", short(r["class"]), r["polymorphic"], short(r["bases"])))
    for r in rows(os.path.join(src, "fields.tsv")):
        if r["offset"].isdigit() and r["size"].isdigit() and not re.match(r"pad\w*$", r["name"]):
            out.append(("F", short(r["class"]), r["offset"], r["size"], r["name"], short(r["type"]), r["kind"], short(r["pointee"])))
    for r in rows(os.path.join(src, "dump_globals.tsv")):
        if r["kind"] == "to_object":
            m = re.match(r"\.\?A[VU](.+?)@@$", r["pointee"])
            if m and "@" not in m[1]:
                out.append(("G", r["rva"][2:], m[1]))
    for r in rows(os.path.join(src, "funcs.tsv")):
        out.append(("N", r["rva"], f"{short(r['class'])}::{r['name']}"))
    out += relocated(src, include)
    # a virtual's name comes from the class that declares it: the class itself or a base at offset 0
    slots, at0 = {}, {}
    for r in rows(os.path.join(src, "virtuals.tsv")):
        if r["slot"].isdigit() and r["vtable_index"] == "0":
            slots.setdefault(short(r["class"]), {})[int(r["slot"])] = r["name"]
    for r in rows(os.path.join(src, "classes.tsv")):
        at0[short(r["class"])] = [short(b[:-2]) for b in r["bases"].split(";") if b.endswith("@0")]
    seen = {}
    for r in rows(os.path.join(src, "vtables.tsv")):
        if r["index"] != "0" or not r["rva"]:
            continue
        names = {}
        for c in [r["class"]] + at0.get(r["class"], []):
            for s, name in slots.get(c, {}).items():
                names.setdefault(s, (name, c))
        for s, (name, declarer) in names.items():
            target = qword(int(r["rva"], 16) + 8 * s)
            if target and base <= target < base + 0x8000000:
                seen.setdefault(target, []).append((r["class"], declarer, name))
    for target, owners in seen.items():  # shared by several classes: the class that declares the function
        cls = owners[0][0] if len({o[0] for o in owners}) == 1 else owners[0][1]
        out.append(("N", f"{target - base:x}", f"{cls}::{owners[0][2]}"))
    os.makedirs(os.path.dirname(table(BASE)), exist_ok=True)
    with gzip.open(table(BASE), "wt", encoding="utf-8", newline="\n") as f:
        for row in out:
            f.write("\t".join(row) + "\n")
    return len(out)


# A plain phrase for the game types a crash most often runs through; a type not listed shows by its own name.
GLOSSARY = [
    (r"PlayerCharacter$", "the player"),
    (r"(Actor|Character)$", "an NPC or creature"),
    (r"TESObjectREFR$", "a placed object in a cell"),
    (r"TESObjectCELL$", "a cell"),
    (r"TESForm$", "a record"),
    (r"ActorKnowledge$", "what one actor knows about another, for detection"),
    (r"AIProcess$", "an actor's AI state"),
    (r"NavMeshObstacleManager$", "the manager of objects that block NPC paths"),
    (r"BSLightingShaderMaterial\w*$", "a mesh's material: its textures and shader settings"),
    (r"NiSourceTexture$", "a texture"),
    (r"(BSXAudio2Audio|BSAudioManager|BSAudio)$", "the game's sound system"),
    (r"\w*GameSound$", "a playing sound"),
    (r"(NiNode|BSFadeNode|NiAVObject)$", "a node of a 3D model"),
    (r"\w*TriShape$", "a mesh shape"),
    (r"(hkp|bhk)\w+$", "a physics object"),
    (r"BSScript::\w+$", "part of the Papyrus script engine"),
]

# The game system a crash is in, from the class names along its path and its functions.
SYSTEMS = [
    (r"BSLightingShader|BSShader|BSBatchRenderer|BSGraphics|Material|NiSourceTexture|BSRender", "rendering (shaders, materials and textures)"),
    (r"NavMesh|Navmesh|Pathing|PathingRequest", "NPC pathfinding (navmesh)"),
    (r"ActorKnowledge|Detection", "AI detection (who notices whom)"),
    (r"XAudio|BSAudio|BSSound|GameSound|Sound", "sound"),
    (r"\bhkp|\bbhk|Havok", "physics (Havok)"),
    (r"\bhkb|Animation|BShkb|Behavior", "animation (behaviour graphs)"),
    (r"BSScript|Papyrus|VirtualMachine", "Papyrus scripts"),
    (r"SaveLoad|BGSSave|BGSLoad", "saving and loading"),
    (r"GFx|Scaleform|Menu\b|UI\b", "the interface (menus)"),
    (r"AIProcess|HighProcess|Actor|Character", "actors (NPCs and creatures)"),
    (r"TESObjectCELL|GridCell|TESWorldSpace", "cell loading"),
    (r"NiNode|NiAVObject|BSFadeNode|TriShape|NiSkin", "3D models (meshes and skeletons)"),
]


def phrase(cls):
    for pat, text in GLOSSARY:
        if re.search(pat, cls or ""):
            return text
    return None


def system(names):
    text = " ".join(n for n in names if n)
    return next((s for pat, s in SYSTEMS if re.search(pat, text)), None)


def array_elem(t):
    m = re.match(r"BS(?:TArray|TSmallArray|ScrapArray)<(.+?)(?:, [\w:<>]+Allocator\w*<?\d*>?)?>$", t)
    return m[1] if m else None


def pointee(t):
    m = re.match(r"(?:NiPointer|BSTSmartPointer<|hkRefPtr)<?(.+?)(?:, \w+)?>$", t) or re.match(r"(?:const )?([\w:]+(?:<.+>)?) \*$", t)
    return m[1] if m else None


class Names:
    def __init__(self, version=BASE):
        self.fields, self.bases, self.poly, self.globals, self.funcs = {}, {}, set(), {}, {}
        moved = []
        if os.path.exists(table(version)):
            with gzip.open(table(version), "rt", encoding="utf-8") as f:
                for line in f:
                    r = line.rstrip("\n").split("\t")
                    if r[0] == "F":
                        self.fields.setdefault(r[1], []).append((int(r[2]), int(r[3]), r[4], r[5], r[6], r[7]))
                    elif r[0] == "B":
                        if r[2] == "1":
                            self.poly.add(r[1])
                        self.bases[r[1]] = [(b.rsplit("@", 1)[0], int(b.rsplit("@", 1)[1])) for b in r[3].split(";") if "@" in b]
                    elif r[0] == "G":
                        self.globals[int(r[1], 16)] = r[2]
                    elif r[0] == "R":
                        moved.append(r[1:])
                    else:
                        self.funcs.setdefault(int(r[1], 16), r[2])
        self.ids = {} if version in SE_IDS else load_rename()  # SE versions get the names carried into the table
        for cls, kind, t, name, rule in moved:  # the table holds 1.6.1170's layout; move these to version's
            old, new = offset(BASE, rule), offset(version, rule)
            if kind == "B":
                for k, bs in self.bases.items():
                    at = 0 if k == cls else next((o for b, o in bs if b == cls), None)
                    if at is None:
                        continue
                    shift = {(x, at + old + rel) for x, rel in [(t, 0)] + self.bases.get(t, [])} if old is not None else set()
                    bs[:] = [p for p in bs if p not in shift]
                    if new is not None:
                        bs += [(x, at + new + rel) for x, rel in [(t, 0)] + self.bases.get(t, [])]
                continue
            inner = self.fields.get(f"{cls}::{t}") or self.fields.get(t) or []
            size = max((o + s for o, s, *_ in inner), default=8)
            if old is not None and old != new:  # 1.6.1170's copy of the member's fields, in place
                self.fields[cls] = [x for x in self.fields.get(cls, []) if not old <= x[0] < old + size]
            if new is None or (old == new and inner):
                continue
            if inner:  # flat, as 1.6.1170's table has them
                self.fields.setdefault(cls, []).extend((new + o,) + tuple(rest) for o, *rest in inner)
            else:
                kind_ = "ptr" if t.endswith("*") else "value"
                self.fields.setdefault(cls, []).append((new, size, name[0].lower() + name[1:], t, kind_, pointee(t) or ""))

    def function(self, rva, fid):
        """A function's name: CommonLib's, else the Address Library Database's (its *_ guesses made readable)."""
        n = self.funcs.get(rva) or (self.ids.get(fid) if fid else None)
        if not n:
            return None
        n = n.rstrip("*").rstrip("_")
        n = re.sub(r"::Func(\d+)$", r"::virtual function \1", n)
        n = re.sub(r"::Unk_([0-9A-F]+)$", lambda m: f"::virtual function {int(m[1], 16)}", n)
        return re.sub(r"::sub$", " (unnamed function)", n)

    def field(self, cls, off, depth=0):
        """The field of cls that starts at off -> (name, type, kind, pointee); looks through bases and nested structs."""
        for o, size, name, t, kind, pt in self.fields.get(cls, []):
            if o <= off < o + size and kind == "value" and depth < 4:  # a nested struct's own member, even at its start
                inner = self.field(t, off - o, depth + 1)
                if inner:
                    return (f"{name}.{inner[0]}",) + inner[1:]
            if o == off:
                return name, t, kind, pt
        for b, bo in self.bases.get(cls, []):
            if depth < 6 and bo <= off:
                found = self.field(b, off - bo, depth + 1)
                if found:
                    return found
        return None

    def kin(self, cls):
        """cls and every class it is built on."""
        return {cls}.union(*(self.kin(b) for b, _ in self.bases.get(cls, [])))

    def foreign(self, have, want):
        """Whether an object of class have cannot be the object of class want that belongs there."""
        return bool(have and want and have in self.fields and want in self.fields and want not in self.kin(have) and have not in self.kin(want))

    def parts(self, cls, at=0, depth=0):
        """The base objects with a function table inside cls after its start -> {offset: class}. The log gives a pointer to one the whole's type."""
        out = {}
        for b, bo in self.bases.get(cls, []):
            if depth < 6:
                out.update({o: c for o, c in self.parts(b, at + bo, depth + 1).items() if o not in out})
                if at + bo and b in self.poly:
                    out[at + bo] = b
        return out

    def relabel(self, raws, whole):
        """Logged values with each pointer to an inner part, when the whole object's start is logged too, under the part's own class."""
        whole = {(raw[0], raw[1]) for raw in whole}
        out = {}
        for k, raw in raws.items():
            m = re.match(r"\((\w+)\*\)", raw[1] or "")
            part = next((c for o, c in self.parts(m[1]).items() if (raw[0] - o, raw[1]) in whole), None) if m else None
            out[k] = (raw[0], f"({part}*) in {m[1]}", raw[2]) if part else raw
        return out


def load_rename():
    """Address Library ID -> the community's name (downloaded into cache/ on first use)."""
    if not os.path.exists(RENAME):
        try:
            import urllib.request
            data = urllib.request.urlopen(RENAME_URL, timeout=30).read()
            os.makedirs(os.path.dirname(RENAME), exist_ok=True)
            open(RENAME, "wb").write(data)
        except OSError:
            return {}
    out = {}
    for line in open(RENAME, encoding="utf-8", errors="replace"):
        k = line.split(" ", 1)
        if len(k) == 2 and k[0].isdigit():
            out[k[0]] = k[1].strip()
    return out


def carry(version, mapfile):
    """The 1.6.1170 table with its globals and function names moved to the version's addresses, then the Address
    Library Database's names by AE ID (CommonLib's come first and win)."""
    ids, rvas = {}, {}
    for line in open(mapfile, encoding="utf-8"):
        aeid, old, new = line.split()
        rvas[int(old, 16)] = int(new, 16)
        if aeid != "-":
            ids[aeid] = int(new, 16)
    out = []
    with gzip.open(table(BASE), "rt", encoding="utf-8") as f:
        for line in f:
            r = line.rstrip("\n").split("\t")
            if r[0] in ("G", "N"):
                new = rvas.get(int(r[1], 16))
                if new is None:
                    continue
                r[1] = f"{new:x}"
            out.append(r)
    out += [("N", f"{ids[k]:x}", v) for k, v in load_rename().items() if k in ids]
    os.makedirs(os.path.dirname(table(version)), exist_ok=True)
    with gzip.open(table(version), "wt", encoding="utf-8") as f:
        f.writelines("\t".join(r) + "\n" for r in out)
    return len(out)


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "carry":
        print(f"{carry(sys.argv[2], sys.argv[3])} rows written to {table(sys.argv[2])}")
    elif len(sys.argv) == 4:
        print(f"{build(sys.argv[1], sys.argv[2], sys.argv[3])} rows written to {table(BASE)}")
    else:
        sys.exit(__doc__)
