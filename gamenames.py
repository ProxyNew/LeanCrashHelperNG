"""Game-side names for a crash: class fields, singletons and function names in the game's own terms.

Build once per game version from EffectMap's CommonLibSSE-NG tables (GPL-3.0, so the result stays in cache/ and is not
shipped):  python -I gamenames.py <EffectMap out/commonlib> <unpacked SkyrimSE.exe>
"""
import gzip
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TABLE = os.path.join(HERE, "cache", "game-names.tsv.gz")
RENAME = os.path.join(HERE, "cache", "skyrimae.rename")
RENAME_URL = "https://raw.githubusercontent.com/meh321/AddressLibraryDatabase/main/skyrimae.rename"


def rows(path):
    with open(path, encoding="utf-8") as f:
        head = f.readline().rstrip("\n").split("\t")
        for line in f:
            yield dict(zip(head, line.rstrip("\n").split("\t")))


def short(cls):
    return re.sub(r"\bRE::", "", cls)


def build(src, exe):
    """Fields (F), bases (B), what a global holds (G) and function names (N), one row each."""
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
    os.makedirs(os.path.dirname(TABLE), exist_ok=True)
    with gzip.open(TABLE, "wt", encoding="utf-8", newline="\n") as f:
        for row in out:
            f.write("\t".join(row) + "\n")
    return len(out)


# A plain phrase for the game types a crash most often runs through; a type not listed shows by its own name.
GLOSSARY = [
    (r"PlayerCharacter$", "the player"),
    (r"(Actor|Character)$", "an NPC or creature"),
    (r"TESObjectREFR$", "a placed object, a reference in a cell"),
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
    def __init__(self):
        self.fields, self.bases, self.poly, self.globals, self.funcs = {}, {}, set(), {}, {}
        if os.path.exists(TABLE):
            with gzip.open(TABLE, "rt", encoding="utf-8") as f:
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
                    else:
                        self.funcs.setdefault(int(r[1], 16), r[2])
        self.ids = load_rename()

    def have(self):
        return bool(self.fields)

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
            if o == off:
                return name, t, kind, pt
            if o < off < o + size and kind == "value" and depth < 4:
                inner = self.field(t, off - o, depth + 1)
                if inner:
                    return (f"{name}.{inner[0]}",) + inner[1:]
        for b, bo in self.bases.get(cls, []):
            if depth < 6 and bo <= off:
                found = self.field(b, off - bo, depth + 1)
                if found:
                    return found
        return None

    def siblings_with_pointer(self, cls, off):
        """Classes that share cls's first base and keep a pointer at off: what code reading a pointer there expects."""
        first = (self.bases.get(cls) or [(None, 0)])[0][0]
        out = []
        for c, bs in self.bases.items():
            if c != cls and bs and bs[0][0] == first:
                f = self.field(c, off)
                if f and f[2] in ("ptr", "smartptr"):
                    out.append((c, f[0]))
        return sorted(out)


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


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    print(f"{build(sys.argv[1], sys.argv[2])} rows written to {TABLE}")
