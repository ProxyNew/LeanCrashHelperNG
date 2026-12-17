"""Game-side names for a crash: class fields, singletons and function names in the game's own terms.

Build once for 1.6.1170 from tables of CommonLibSSE-NG's classes (classes.tsv, fields.tsv, virtuals.tsv, vtables.tsv,
funcs.tsv, relocated.tsv) and dump_globals.tsv, the class of the object each global held in a running game:
    python -I gamenames.py <folder of the tables> <unpacked SkyrimSE.exe 1.6.1170> <CommonLibSSE-NG include>
The include folder gives the members and bases CommonLib places per runtime (its RUNTIME_DATA and RUNTIME_CAST
accessors and RelocateMember calls); Names(version) puts them at that version's offset.
then carry it to another version:  python -I gamenames.py carry <version> <map.tsv>
map.tsv: one row per matched item, "<AE ID or -> <1.6.1170 RVA> <the version's RVA>" (hex RVAs, tab-separated), from
a function and data matcher. Class layouts are taken as 1.6.1170's.
"""
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = "1.6.1170"


def table(version):
    return os.path.join(HERE, "cache", version, "game-names.tsv")
RENAME = os.path.join(HERE, "cache", "skyrimae.rename")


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


def numbers(rule):
    """Whether a rule's offsets are numbers (a few use named constants, which the reader cannot place)."""
    r = rule.split(",")
    return all(re.fullmatch(r"0x[0-9A-Fa-f]+|\d+", x) for x in r[1 if r[0] in ("pair", "vr", "se", "ae") else 2:])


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
    return [row for row in out if numbers(row[5])]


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
    with open(table(BASE), "w", encoding="utf-8", newline="\n") as f:
        for row in out:
            f.write("\t".join(row) + "\n")
    return len(out)


def load_rename():
    """Address Library ID -> the community's name, when that file is in cache/."""
    if not os.path.exists(RENAME):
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
    with open(table(BASE), encoding="utf-8") as f:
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
    with open(table(version), "w", encoding="utf-8") as f:
        f.writelines("\t".join(r) + "\n" for r in out)
    return len(out)


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "carry":
        print(f"{carry(sys.argv[2], sys.argv[3])} rows written to {table(sys.argv[2])}")
    elif len(sys.argv) == 4:
        print(f"{build(sys.argv[1], sys.argv[2], sys.argv[3])} rows written to {table(BASE)}")
    else:
        sys.exit(__doc__)
