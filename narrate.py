"""Any crash in words a player can use: what failed, where the bad value came from, what was involved, what to do.

There is no list of known crashes here. Each part is a complete translation of one input: every exception and place the
processor can stop at (fault), every 64-bit value (kind), every term the kernel prints (say), and every sort of thing a
log can tie to the crash (suspects), each sort with its own steps. A crash nobody has seen before is put together from
the same parts. `strength` says how a suspect is tied to the crash: "direct" when it is the failing code or supplied or
holds the failing value, "near" when the functions that crashed were only working with it or were called by it, "far" when it was only further out on the call stack.
"""
import html
import re
import struct
from collections import namedtuple

import leancrashhelper as c
import gamenames

e = html.escape
Suspect = namedtuple("Suspect", "strength sort name why steps")

DRIVER = re.compile(r"(?i)^(nv\w+|amd\w+|ati\w+|igd\w+|ig\w+icd\w*|vulkan-1|openvr_api|vrclient\w*)\.dll$")
SYSTEM = re.compile(r"(?i)^(kernel32|kernelbase|ntdll|ucrtbase\w*|vcruntime\w*|msvcp\w*|user32|win32u|gdi32\w*|d3d\w+|dxgi|combase|"
                    r"xaudio2_\d|steam_api64|skse64\w*|sksevr\w*|rpcrt4|ole32|ws2_32|xinput\w*|dinput8|bink2w64)\.(dll|exe)$")
ALLOCATOR = re.compile(r"(?i)^(tbbmalloc\w*|mimalloc\w*|jemalloc\w*|rpmalloc\w*)\.dll$")
ASSET = re.compile(r"(?i)([\w\[][\w \\/.'()&+\[\],!@#$~=-]*\.(?:nif|tri|dds|hkx|egm|egt|btr|bto|btt|swf|fuz|xwm|wav|ess|bsa|ini|json|toml|txt))\b")

EXCEPTIONS = {  # what Windows calls the stop; any other code is shown by its own name
    "EXCEPTION_STACK_OVERFLOW": "ran out of stack: some code kept calling itself without end",
    "EXCEPTION_INT_DIVIDE_BY_ZERO": "divided a number by zero",
    "EXCEPTION_IN_PAGE_ERROR": "could not read part of a file that was in use from the disk (a failing drive or a lost connection)",
    "EXCEPTION_ILLEGAL_INSTRUCTION": "reached bytes that are not an instruction",
    "EXCEPTION_PRIV_INSTRUCTION": "reached an instruction no program may run",
    "EXCEPTION_BREAKPOINT": "stopped itself on purpose: a check in the code failed",
}


# ---------------------------------------------------------------- a value

def as_text(v):
    """The characters a value is made of, when it is text: 4 to 8 of them, then only zeros."""
    b = v.to_bytes(8, "little").rstrip(b"\0")
    plain = re.fullmatch(rb"[A-Za-z0-9_ ./\\:;,'()\[\]-]+" if len(b) < 8 else rb"[ -~]+", b)
    return b.decode() if len(b) >= 4 and plain else None


def kind(v, crash):
    """Any 64-bit value -> (its kind, in words, what finding it where an address belongs means)."""
    if v == 0:
        return "null", "nothing there (null)", "That object does not exist: it was never loaded, never set up, or already removed"
    if v < 0x10000:
        return "small", f"the small number {v}", "The memory there holds other data than the code expects, or the object around it does not exist"
    t = as_text(v)
    if t:
        return "text", f"a piece of text ('{t}')", "Text was written over that memory, or the code read the wrong place"
    hi, lo = v >> 32, v & 0xFFFFFFFF
    if v < 1 << 32 and lo & 0xFFFF == 0 and 1e-4 < abs(struct.unpack("<f", struct.pack("<I", lo))[0]) < 1e7:
        f = struct.unpack("<f", struct.pack("<I", lo))[0]
        return "float", f"the number {f:g} with a decimal point", "The code took a plain number for an object, so it is probably looking at the wrong kind of object"
    canonical = v < 0x0000800000000000 or v >= 0xFFFF800000000000
    if crash.base and crash.base <= v < crash.base + 0x4000000:
        return "image", "a fixed part of the game's own program, which is read-only", "The code was handed a built-in object where it needs one it can change"
    if any(x in (0xDDDDDDDD, 0xFEEEFEEE, 0xCDCDCDCD, 0xBAADF00D, 0xDEADBEEF) for x in (hi, lo)):
        return "freed", "a fill pattern that marks freed or never-set memory", "The object was already deleted, or never set up"
    f = [struct.unpack("<f", struct.pack("<I", x))[0] for x in (lo, hi)]
    if not canonical and all(x == 0 or 1e-4 < abs(x) < 1e6 for x in f):
        return "float", f"two numbers with a decimal point ({f[0]:g} and {f[1]:g})", \
            "The code took plain numbers for an object: that memory was reused, or it is looking at the wrong kind of object"
    memory = getattr(crash, "memory", None)
    if canonical and v < 1 << 47 and memory:
        state = memory.state(v)
        if state in ("free", "reserved"):
            return "gone", f"an address ({v:#x}) where there is no memory", "The memory was given back before this code used it, or the address was damaged"
        if state == "data":
            return "data", f"an address ({v:#x}) that does exist", "The failing part lies past the memory that is there, or it was released at that very moment"
        return "gone", f"an address ({v:#x}) that may not be used this way", "The address was damaged, or points at the wrong thing"
    if canonical and v < 1 << 47:
        return "gone", f"an address ({v:#x}) with nothing usable behind it", \
            "Possibly the object was already deleted, or the address was damaged; the log cannot tell which"
    return "garbage", f"a value that is not a valid address ({v:#x})", \
        "Possibly the object was deleted and its memory reused, or something wrote over it; the log cannot tell which"


# ---------------------------------------------------------------- a kernel term

def named(cls):
    """A class for a player: the plain phrase when there is one, with the game's own name."""
    p = gamenames.phrase(cls)
    return f"{p} ({cls})" if p else f"{cls} object"


def say(p, live, names, root):
    """Any place the kernel prints -> (words for what is stored there or None when nothing on the way has a name, its
    class or None, 'object' or 'list')."""
    k = p[0]
    if k == "load" and p[1] == ("image", 0):
        cls = names.globals.get(p[2])
        return cls and f"the game's {cls}", cls, "object"
    if k == "load":
        text, cls, shape = say(p[1], live, names, root)
        seen = typed(live(p[1]))
        if seen and not names.foreign(seen, cls):  # else other data has taken that place: say what belongs there
            cls = seen
        cls = cls if cls != "void" else None
        holder = a(named(cls)) if cls else text
        if cls and cls == seen and whole(live(p[1])) != cls:
            holder = f"the {cls} part of {a(named(whole(live(p[1]))))}"
        if shape == "list":
            return f"an entry of {text}", cls, "object"
        f = cls and p[2] is not None and names.field(cls, p[2])
        if f and f[2] not in ("ptr", "smartptr") and not gamenames.array_elem(f[1]) and names.parts(cls):
            f = None  # no pointer is kept there, so this is more likely a pointer to a part further inside the object
        if f:
            name, ftype, fkind, pt = f
            elem, inner = gamenames.array_elem(ftype), pt and gamenames.pointee(pt)
            if elem or fkind == "ptr" and inner:
                return f"the {name.split('.')[0]} list of {holder}", (gamenames.pointee(elem) or elem) if elem else inner, "list"
            return f"the {name} of {holder}", (pt or gamenames.pointee(ftype) or None) if fkind in ("ptr", "smartptr") else None, "object"
        if cls in names.poly and p[2] == 0:
            return f"the function table of {holder}", None, "object"
        return inside(holder), None, "object"
    if k in ("reach", "plus"):
        text, cls, _ = say(p[1], live, names, root)
        return inside(a(named(cls)) if cls else text), None, "object"
    if k == "or":
        alts = [say(x, live, names, root) for x in p[1]]
        words, classes = list(dict.fromkeys(x[0] for x in alts)), {x[1] for x in alts}
        return None if None in words else " or ".join(words), classes.pop() if len(classes) == 1 else None, "object"
    return root(p), typed(live(p)), "object"


def inside(holder):
    return holder if not holder or holder.startswith("something inside ") else f"something inside {holder}"


def a(words):
    return words if re.match(r"(an?|the) ", words) else ("an " if words[:1].upper() in "AEIOU" else "a ") + words


def typed(raw):
    """The class the log shows for a live value, or None."""
    t = re.match(r"\(([^)]*)\)", raw[1] or "") if raw else None
    t = re.sub(r"^`anonymous namespace'::", "", t[1]).rstrip("*").strip() if t else ""
    return t if re.fullmatch(r"[A-Za-z_][\w:]*", t) and t not in ("void", "size_t", "char", "int", "float") else None


def whole(raw):
    """The class of the object a live value points to or into (gamenames.relabel marks a pointer to an inner part)."""
    m = re.match(r"\(\w+\*\) in (\w+)$", raw[1] or "") if raw else None
    return m[1] if m else typed(raw)


# ---------------------------------------------------------------- what the log ties to the crash

def details(raw):
    """The lines Crash Logger printed about the value itself, not about a record it refers to."""
    lines = [d for d in (raw[2] if raw else []) if d.strip()]
    least = min((len(d) - len(d.lstrip()) for d in lines), default=0)
    return [d.strip() for d in lines if len(d) - len(d.lstrip()) == least]


def record(raw):
    """A record or model under a live value -> {type, name, id, chain of plugins, mesh}, or None."""
    d, text = details(raw), "\n".join(raw[2]) if raw else ""
    base = []  # a placed object's lines have its base record's among them, from "Object Reference:" to that record's FormType
    if "Object Reference:" in d:
        i = d.index("Object Reference:")
        j = next((n for n in range(i, len(d)) if d[n].startswith("FormType:")), len(d) - 1)
        d, base = d[:i] + d[j + 1:], d[i:j + 1]
    get = lambda key, d=d: next((m[1] for x in d for m in [re.match(key + r': "?([^"]+?)"?$', x)] if m), None)

    def plugins(d):
        chain = [x.strip() for x in (get("Modified by", d) or "").split("->") if x.strip()]
        files = [m[1] for x in d for m in [re.match(r'File: "([^"]+)"', x)] if m]
        return chain or [f for f in files if re.search(r"(?i)\.es[mpl]$", f)][:1]

    chain = plugins(d)
    mesh = re.search(r'(?i)File: "([^"]+\.nif)"', text)
    fid = get("FormID")
    if not (fid or mesh) or fid and int(fid, 16) in (0x7, 0x14):  # the player is on every stack
        return None
    return {"type": whole(raw), "name": get("Name") or get("Full Name") or get("Name", base) or get("EditorID"), "id": fid, "chain": chain,
            "deleted": any(x.startswith("Flags:") and "kDeleted" in x for x in d), "base": base and get("FormID", base) and (get("FormID", base), plugins(base)), "mesh": mesh and mesh[1], "broken": whole(raw) == "TESObjectREFR" and "Object Reference: None" in d}


def version_of(crash, dll):
    m = re.search(r"(?im)^\t" + re.escape(dll) + r"\s+v?([\d.]+)\s*$", c.section(crash.text, "SKSE PLUGINS"))
    return f" {m[1]}" if m else ""


def source(crash, index):
    """The plugin function and source line Crash Logger printed for a call-stack frame, or ''."""
    m = re.search(rf"^\s*\[\s*{index}\s*\](?:\[[PS]\])?\s[^|\n]*\|\s*(\S.*?):(\d+) (.+?)\s*$", crash.text, re.M)
    if not m:
        return ""
    f = re.search(r"([A-Za-z_~][\w:~]*(?:::[\w~]+)+)\(", m[3]) or re.match(r"\?([\w@]+?)@@", m[3])
    f = f and ("::".join(reversed(f[1].split("@"))) if "@" in f[1] else f[1])
    name = re.split(r"[\\/]", m[1])[-1]
    return f"{f} ({name}:{m[2]})" if f else f"{name}:{m[2]}"


def is_mod(module, crash):
    return bool(module) and module != crash.game and not any(x.match(module) for x in (SYSTEM, DRIVER, ALLOCATOR))


def dll_steps(crash, dll):
    if dll.lower().startswith("usvfs"):
        return [f"Update Mod Organizer 2: <b>{e(dll)}</b> is the part of it that shows your mods to the game. If it still crashes, report it to its authors with this log."]
    v = version_of(crash, dll)
    return [f"Check that <b>{e(dll)}</b>" + (f" (the log shows version{v})" if v else "") + f" is its newest build and the one made for Skyrim {crash.version}.",
            f"To test, turn off the mod that contains <b>{e(dll)}</b> and repeat what you were doing. If the crash stops, send its author this log: the fault is in it, or in what another mod gave it."]


VANILLA = ("skyrim.esm", "update.esm", "dawnguard.esm", "hearthfires.esm", "dragonborn.esm", "skyrimvr.esm")


def record_steps(r):
    out = []
    if r["broken"] and r["chain"]:
        return [f"Open {r['id']} in xEdit and look at its base object (NAME) in <b>{e(r['chain'][-1])}</b>: it is missing. Install the version of that "
                "plugin made for the mods you have, or turn the plugin off on a copy of the save to test."]
    if r["base"] and r["base"][1] and r["base"][1][-1].lower() not in VANILLA:
        out.append(f"Open {r['base'][0]}, the record this object is made from, in xEdit and compare the version from <b>{e(r['base'][1][-1])}</b>, the one the game "
                   "uses, with the others. Update that plugin, or turn it off on a copy of the save to test.")
    if r["id"]:
        temp = r["id"].upper().startswith("0XFF")
        placed = r["type"] in ("TESObjectREFR", "Character", "Actor")
        if r["chain"] and r["chain"][-1].lower() not in VANILLA and not temp:
            out.append(f"Open {r['id']} in xEdit and compare the version from <b>{e(r['chain'][-1])}</b>, the one the game uses, with the others. "
                       f"Update that plugin, or turn it off on a copy of the save to test.")
        if placed and not temp:  # a temporary object gets another ID each time
            out.append(f"To test whether this object is the trigger: before the crash happens, open the console, type <code>prid {r['id'][2:]}</code>, "
                       "then <code>disable</code>. Do not save afterwards.")
    if r["mesh"]:
        out += file_steps(r["mesh"])
    return out


def file_steps(name):
    if name.lower().endswith(".ess"):
        return [f"Load an older save than <b>{e(name)}</b>. If that works, this save is damaged or needs a mod that is no longer installed."]
    if re.search(r"(?i)\.(ini|json|toml|txt)$", name):
        return [f"Open <b>{e(name)}</b> and look for a typing mistake or a plugin, name or form ID that no longer exists; or move the file away to test."]
    return [f"Find which mod supplies <b>{e(name)}</b> (Mod Organizer 2: the Data tab, search for {e(re.split(r'[\\/]', name)[-1])}). Reinstall that mod, or hide "
            "its copy of the file so another one is used."]


def describe(r):
    out = a(named(r["type"])) if r["type"] else "a model" if r["mesh"] else "an object"
    out += f' "{e(r["name"])}"' if r["name"] else ""
    out += " that was already marked as deleted" if r["deleted"] else ""
    out += f" ({r['id']}" + (f", as {e(r['chain'][-1])} sets it up" if r["chain"] else "") + ")" if r["id"] else ""
    if r["base"] and r["base"][1] and r["base"][1][-1].lower() not in VANILLA:
        out += f", made from {r['base'][0]}, as {e(r['base'][1][-1])} sets it up"
    return out + (f", with the model {e(r['mesh'])}" if r["mesh"] else "")


def script(crash, native_call):
    """The Papyrus script that was running a native function -> (native, script file, its plugin), from the log."""
    if not native_call:
        return None
    traces = [[l for l in t.splitlines() if l.startswith("[") and ' - "' in l] for t in re.split(r"Stack Trace:", crash.text)[1:]]
    if not traces:
        traces = [[l for l in crash.text.splitlines() if re.match(r'\s*\[.+ - "[^"]+\.psc" Line', l)]]
    fn = re.search(r'NativeFunction[^\n]*\n\s*Function: "(\w+)"', crash.text)
    top = lambda t: bool(fn and t and re.search(rf"\.{fn[1]}\(\)", t[0], re.I))
    trace = next((t for t in traces if top(t)), None) or next((t for t in traces if t), [])
    m = next((m for l in trace for m in [re.match(r'\s*(.+?) - "([^"]+\.psc)" Line', l)] if m), None)
    if not m:
        return None
    plugin, fid = None, re.search(r"\(([0-9A-F]{8})\)", m[1])
    if fid:
        key = f"FE:\\s*0*{int(fid[1][2:5], 16):X}" if fid[1].startswith("FE") else f"\\s*{fid[1][:2]}"
        pm = re.search(rf"^\t\[{key}\]\s+(.+?)\s*$", c.section(crash.text, "PLUGINS"), re.M)
        plugin = pm and pm[1]
    return fn and fn[1], m[2], plugin


def own_stack(crash, frames):
    """The log's stack slots that belong to the innermost call-stack frames: up to the return address of the last."""
    want, last, seen = [f for f in crash.frames if f[1]][1:frames + 1], -1, False
    for _, _, mod, off, _ in want:
        tail = f"{mod}+{off:07X}".lower()
        slot = next((o for o, x in sorted(crash.stack.items()) if o > last and tail in x[1].lower()), None)
        if slot is not None:
            last, seen = slot, True
    return [x for o, x in sorted(crash.stack.items()) if seen and o <= last]


def files(raws):
    """Names of game files among the text values, nearest first."""
    texts = [m[1] for x in raws for m in [re.search(r'\(char\*\) "([^"]*)"', x[1] or "")] if m and len(m[1]) < 200 and x[0] & 0xFFFFFFFF > 0xFFFF]  # else a pointer half overwritten by a small number
    part = lambda t, m: m.start() and t[m.start() - 1] in "\\/" and not re.search(r"[\\/]", m[1])  # only the end of a longer path
    return list(dict.fromkeys(m[1].strip() for t in texts for m in [ASSET.search(t)] if m and not part(t, m) and not re.search(r"(?i)skyrim(prefs|custom|vr)?\.ini$", m[1])))


def suspects(crash, frames, items, names):
    """Everything the log and the kernel tie to the crash, strongest first."""
    out, seen = [], set()

    def add(strength, sort, name, why, steps):
        if name.lower() not in seen:
            seen.add(name.lower())
            out.append(Suspect(strength, sort, name, why, steps))

    probable = [f for f in crash.frames if f[1]]
    if crash.thrower and is_mod(crash.thrower, crash):
        add("direct", "dll", crash.thrower, "raised the error", dll_steps(crash, crash.thrower))
    if is_mod(crash.module, crash):
        where = source(crash, next((f[0] for f in probable), 0))
        add("direct", "dll", crash.module, "was running when it crashed" + (f", in {e(where)}" if where else ""), dll_steps(crash, crash.module))
    for mod, off, n, _, into in getattr(crash, "hooks", []):
        if mod == crash.module and off <= crash.offset < off + n:
            add("direct", "dll", into, "changed the game code that crashed (recorded by the LEANCrashHelper plugin)", dll_steps(crash, into))
    # the DLL the innermost run of game (or system) code was called from; the kernel says whether the bad value came in there
    k = next((i for i, f in enumerate(probable) if is_mod(f[2], crash) and f[2] != crash.module), None)
    reach = 3  # how many frames out still counts as near; all of a crashing mod's own
    if is_mod(crash.module, crash):
        reach = max(3, next((i for i, f in enumerate(probable) if f[2] != crash.module), len(probable)))
    slot = re.search(r"-> (\S.*?\.dll)\+", crash.stack[0][1]) if (crash.module is None or len(probable) == 1) and 0 in crash.stack else None
    if slot and is_mod(slot[1], crash):  # a call to a bad address: the caller's return address is on top of the stack
        add("direct" if crash.module is None else "near", "dll", slot[1], "made the call that crashed" if crash.module is None else
            "has its address on top of the stack, so it probably called the code that crashed", dll_steps(crash, slot[1]))
    if k is not None:
        f, gave = probable[k], any(handed(crash, frames, it) == probable[k][2] for it in items if it["role"] != "argument")
        where = source(crash, f[0])
        if gave or k <= reach:
            why = ("gave the game the value that failed, or passed it on" if gave else f"called <b>{e(crash.module)}</b>, which crashed" if is_mod(crash.module, crash) else "called the code that crashed") + (f", in {e(where)}" if where else "")
            add("direct" if gave else "near", "dll", f[2], why, dll_steps(crash, f[2]))
    if crash.module and DRIVER.match(crash.module):
        add("direct", "driver", crash.module, "is the graphics or VR driver, and was running when it crashed",
            ["Update or cleanly reinstall the graphics driver, and turn off overlays, ReShade, upscalers and frame generation to test."])
    s = script(crash, any("NativeFunctionBase::Call" in (names.function(x["f"], x["id"]) or "") for x in frames) if names else False)
    if s:
        native, psc, plugin = s
        add("direct", "script", psc, "is the Papyrus script that was calling the game" + (f"'s {native} function" if native else "") + (f"; it belongs to <b>{e(plugin)}</b>" if plugin else ""),
            [f"Update the mod that has <b>{e(plugin or psc)}</b>. If it still crashes, report it to its author with this log" + (f" and the script name {e(psc)}." if plugin else ".")])
    taken = [t[1][0] for it in items for t in [reused(it, crash, names)] if t]  # it only happens to lie there now: no suspect
    paths = [raw for it in items if it["path"] for raw in [it["path"][3]] + [x[1] for x in it["path"][1]] if raw and raw[0] not in taken]
    for raw in reversed(paths):
        r = record(raw)
        if r:
            add("direct", "record", r["id"] or r["mesh"], f"is on the path to the failing value: {describe(r)}", record_steps(r))
    stack = own_stack(crash, reach)
    saves = [f for f in files(x for _, x in sorted(crash.stack.items())) if f.lower().endswith(".ess")]
    if saves:
        busy = names and any(re.search(r"Save|LoadGame", names.function(x["f"], x["id"]) or "") for x in frames)
        add("near", "file", max(saves, key=len), "is the save the game was loading or writing" if busy else "is a save whose name was still in memory, so it may have been loaded or written before the crash", file_steps(max(saves, key=len)))
    for name in [f for f in files(list(crash.regs.values()) + stack) if not f.lower().endswith(".ess")][:2]:
        add("near", "file", name, "is a file the code that crashed was holding the name of", file_steps(name))
    held = [r for r in map(record, [x for x in list(crash.regs.values()) + stack if x[0] not in taken]) if r]
    for r in sorted(held, key=lambda r: not r["broken"]):
        if sum(x.sort == "record" for x in out) < 2:
            add("near", "record", r["id"] or r["mesh"], f"is what the code that crashed was working on: {describe(r)}"
                + (f"; {MEANING['data.objectReference']}" if r["broken"] else ""), record_steps(r))
    if not out:  # nothing close: what is further out on the call stack
        for f in [f for f in probable if is_mod(f[2], crash)]:
            if len(out) < 3:
                where = source(crash, f[0])
                add("far", "dll", f[2], "was further out on the call stack" + (f", in {e(where)}" if where else ""), [])
        between = own_stack(crash, next((i for i, f in enumerate(probable) if f[2] != crash.game), len(probable)) - 1)  # among the game's own calls
        for r in [r for r in map(record, between) if r and r["deleted"]][:1]:
            add("far", "record", r["name"] or r["id"], f"was still in use by the calls that crashed: {describe(r)}", [])
        for name in files(x for _, x in sorted(crash.stack.items()))[:1]:
            add("far", "file", name, "is a file name further out on the stack", file_steps(name))
    return sorted(out, key=lambda x: ("direct", "near", "far").index(x.strength))


# ---------------------------------------------------------------- what failed

def operand(crash, items):
    """The register that failed -> (its item or None, role, value): an index too big for any list, else the address."""
    ops = getattr(crash, "operands", None) or c.operand_regs(crash.insn or "", crash.regs)
    held = lambda r: crash.regs[r][0] if r in crash.regs else None
    for r, role in ops:
        v = held(r)
        table = next((held(x) for x, kind_ in ops if kind_ != "index"), None)  # one inside the game's file is a sound address
        fixed = table is not None and crash.base and crash.base <= table < crash.base + 0x4000000
        if role == "index" and v is not None and v >= (0x10000 if fixed else 0x1000000):
            return next((i for i in items if i["reg"] == r), None), "index", v
    for r, role in ops:
        if role != "index" and held(r) is not None:
            return next((i for i in items if i["reg"] == r), None), role, held(r)
    return None, None, None


def fault(crash, items, frames, names):
    """What failed and where the value came from, for any stop the processor can make."""
    place = f"the mod <b>{e(crash.module)}</b>, in its own code," if is_mod(crash.module, crash) else "the game" if crash.module == crash.game else \
        f"<b>{e(crash.module)}</b>" if crash.module else "the game"
    fn = lambda n: names and names.function(frames[n]["f"], frames[n]["id"])
    if crash.thrower:
        said = next((m[1] for x in list(crash.regs.values()) + [x for _, x in sorted(crash.stack.items())]
                     for m in [re.search(r'\(char\*\) "(?=[^"]* )([^"]*(?:error|exception|fail|invalid|cannot|violation)[^"]*)"', x[1] or "", re.I)] if m), None)
        return (f"<b>{e(crash.thrower)}</b> reported an error (a C++ exception) that nothing handled, so the game closed."
                + (f" An error text in memory at the crash: <q>{e(said[:200])}</q>." if said else ""))
    if getattr(crash, "patched", None):
        return ("The game ran code that is not the game's own: the instructions at the crash differ from the game's file. A mod's DLL changed "
                "them, and a DLL made for another game version changes the wrong place.")
    if crash.exception == "EXCEPTION_SINGLE_STEP":
        return ("The game stopped on a debug trap (a hardware breakpoint), not on an error: a debugger, a cheat tool or a mod that hooks "
                "the game that way set it, and nothing handled it.")
    if crash.module is None and crash.access and crash.access[0] != "execute" and crash.offset < 1 << 47 and int(crash.access[1], 16) != crash.offset:
        return ("The game was running code that belongs to none of its files or DLLs, which a mod or tool made while the game ran (a hook, for "
                f"example), and that code tried to {e(crash.access[0])} memory that is not there.")
    if crash.module is None or getattr(crash, "in_data", False) or (crash.insn or "").startswith("int3"):
        what = kind(crash.offset, crash)[1]
        what = ("its own data, not code" if getattr(crash, "in_data", False) else "the empty space between two of its functions") if crash.module else what
        by = f", called from {fn(0)}" if frames and fn(0) else ""
        return (f"The game tried to run code where there is none{by}: a function pointer led to {e(what)}. An object's function "
                f"table was damaged, or the object is gone.")
    it, role, v = operand(crash, items)
    if crash.module and ALLOCATOR.match(crash.module):
        return (f"The crash is in the memory allocator {place}, which is rarely at fault itself: it was given a bad pointer, or its "
                "records were damaged earlier by code that wrote past the end of its memory.")
    stop = EXCEPTIONS.get(crash.exception)
    if stop or v is None and crash.exception != "EXCEPTION_ACCESS_VIOLATION":
        return f"{place[0].upper() + place[1:]} " + (stop or f"stopped with the error {e(crash.exception)}") + "."
    if v is None:  # no register to show: the address it tried, when the log has it
        arg = next((i for i in items if i["role"] == "argument" and i["path"] and last_live(i) is not None
                    and kind(last_live(i), crash)[0] != "gone"), None)
        if arg is None and not crash.access:
            return f"{place[0].upper() + place[1:]} used memory that is not there; the log does not show which value led it there."
        it, role, v = arg, "argument", last_live(arg) if arg else int(crash.access[1], 16)
    if it and it["w"] and it["w"][0] == "at" and it["w"][2] and it["w"][2] == v:
        v = 0  # the place of a field in an object that is not there
    sort, what, means = kind(v, crash)
    if re.match(r"(call|jmp) (qword ptr )?\[", crash.insn or "") and sort == "gone" and (
            crash.access and int(crash.access[1], 16) == (1 << 64) - 1 or it and it["raw"] and it["raw"][2]):
        # a read of all ones means an impossible address, and an object the log describes was there: what it holds as its function is none
        what, means = "one whose function table holds no valid address", "The object was probably already deleted, or it is an object of another kind"
    if crash.access and int(crash.access[1], 16) == (1 << 64) - 1 and "xmm" in (crash.insn or "") and v < 1 << 47 and v % 16:
        # the processor refuses an address this instruction cannot use, and Windows then reports a read of all ones
        what, means = f"an address that is not a multiple of 16 ({v:#x})", "This instruction needs one, so the code was given the address of something else, or a damaged one"
    text = cls = None
    if it and it["w"] and it["w"][0] == "at":
        text, cls, _ = say(it["w"][1], it["live"], names, lambda p: rooted(p, it, frames, crash))
        if it["w"][2] not in (0, None) and sort == "null":
            what = "nothing there (null)"
    if role == "index":
        n = v - (1 << 64) if v >> 63 else v - (1 << 32) if v < 1 << 32 and v >> 31 else v
        what = what if sort == "text" else "a negative number" if n < 0 else "a number far past the end of any list"
        base = next((i for i in items if i["role"] == "address" and i["w"] and i["w"][0] == "at"), None)
        lst = say(base["w"][1], base["live"], names, lambda p: rooted(p, base, frames, crash))[0] if base else None
        lst = lst or "a list"
        means = "The game was reading a mesh file, so a damaged or wrong-format mesh is the likely cause" if "Stream" in lst and "objects" in lst else \
            "The index was worked out wrongly, or read from memory that holds something else"
        return f"{place[0].upper() + place[1:]} looked up an entry in {e(lst)} with a bad index: {n}, {e(what)}. {means}."
    expected = a(named(cls)) if cls else "an object"
    s = f"{place[0].upper() + place[1:]} tried to {'change' if writes(crash) else 'use'} {e(expected)}" + (f" from {e(text)}" if text else "") + f", but found {e(what)} instead"
    if sort == "image" and not writes(crash):
        means = "Possibly the address was damaged"
    s += f". {means}."
    note = it and mistaken(it, names)
    return s + (f" {note}" if note else "") + ((reused(it, crash, names) or (since(it, crash),))[0] if it else "")


def reused(it, crash, names):
    """The object on the kernel's path whose place now holds an object of another kind -> (in words, the log-style value there) or None."""
    p = it["w"][1] if crash.memory and it["w"][0] == "at" else ("none",)
    while p[0] == "load" and p[2] is not None:
        holder, held = it["live"](p[1]), it["live"](p)
        f = typed(holder) and names.field(typed(holder), p[2])
        want, have = f and f[2] in ("ptr", "smartptr") and (f[3] or gamenames.pointee(f[1])), typed(held)
        if names.foreign(have, want):
            r, owner = record(held), record(holder)
            return (f" The saved memory shows more: the {f[0]} of {describe(owner) if owner else a(named(whole(holder)))} should be {a(named(want))}, but that memory "
                    f"now holds {describe(r) if r else a(named(whole(held)))}. Most likely the original was deleted and its memory given to something else "
                    "while the game still used the old address; a damaged address would look the same.", held)
        p = p[1]
    return None


def since(it, crash):
    """What the saved memory adds: the place the value was read from now holds something else, or other threads were using the object."""
    if not it["raw"] or it.get("now") is None or it["w"][2]:
        return ""
    s = ""
    if it["now"] != it["raw"][0]:
        s = (f" By the time the crash was saved, the place it came from held {e(kind(it['now'], crash)[1])} instead: something changed it "
             "after this code read it, or the value came another way.")
    holder = it["live"](it["w"][1][1])
    n = crash.memory.sharing(holder[0] + it["w"][1][2], holder[0]) if holder and crash.memory else 0
    return s + (f" {n} other thread{'s' if n > 1 else ''} had the same object in hand, so two parts of the game may have used it at once." if n else "")


def writes(crash):
    """Whether the crashing instruction writes the memory it names."""
    if crash.access:
        return crash.access[0] == "write"
    m = re.match(r"(?:lock )?(\w+)\s+(?:\w+ ptr )?\[", crash.insn or "")
    return bool(m) and m[1] not in ("cmp", "test", "call", "jmp", "push", "bt", "ucomiss", "comiss")


def last_live(it):
    """The log's value for what an item's path ends at, or None."""
    _, loads, _, rl = it["path"]
    raw = loads[-1][1] if loads else rl
    return raw[0] if raw else None


def rooted(p, it, frames, crash):
    """Words for the root of a term when a player can place it: a value a mod's DLL handed the game."""
    return f"what {handed(crash, frames, it)} handed the game" if p[0] in ("arg", "unknown-arg") and handed(crash, frames, it) else None


def handed(crash, frames, it):
    """The mod DLL that called the outermost traced game function, when the value is an argument of that call."""
    probable = [f[2] for f in crash.frames if f[1]]
    n = probable.index(crash.game) + len(frames) if frames and crash.game in probable else len(probable)
    from_call = it["m"] == len(frames) - 1 and it["w"] and it["w"][0] == "at" and c.has_root_arg(it["w"][1])
    return probable[n] if from_call and n < len(probable) and is_mod(probable[n], crash) else None


MEANING = {  # what an empty field means for a player
    "data.objectReference": "the object has no base object: the record that says what it is (a lamp, a wall, an NPC) does not exist in this load order. "
    "Usual causes are a patch built for other versions of the mods it patches, or a removed mod whose objects another plugin still places",
}


def mistaken(it, names):
    """When the kernel's path ends in a field: what that field says about the crash, from its name and type."""
    if not it["w"] or it["w"][0] != "at" or it["w"][1][0] != "load" or it["w"][1][2] is None:
        return None
    p = it["w"][1]
    cls = typed(it["live"](p[1]))
    f = cls and names.field(cls, p[2])
    if not f:
        return None
    if f[0] in MEANING and it["raw"] and it["raw"][0] in (0, it["w"][2]):
        return "Here that means the game had not loaded its own records yet, or could not." if cls == "PlayerCharacter" else f"Here that means {MEANING[f[0]]}."
    if f[2] not in ("ptr", "smartptr") and not gamenames.array_elem(f[1]) and not names.parts(cls) and it["raw"] and it["raw"][0]:
        return f"In {a(named(cls))} that place holds {e(f[1])}, not an object, so the code is treating it as a type it is not."
    return None


# ---------------------------------------------------------------- the whole

AREA = {  # the part of the game (gamenames.SYSTEMS) -> the mods that touch it, the ones to test first
    "rendering (shaders, materials and textures)": "graphics mods: ENB, Community Shaders, and mesh or texture replacers",
    "NPC pathfinding (navmesh)": "mods that change the place you were in or add NPCs there",
    "AI detection (who notices whom)": "mods that change NPCs, stealth or combat AI",
    "sound": "sound and music mods, and your Windows audio device",
    "physics (Havok)": "physics and ragdoll mods, and mods that add objects where you were",
    "animation (behaviour graphs)": "animation mods; run Pandora, Nemesis or FNIS again after any change to them",
    "Papyrus scripts": "mods with scripts that you added or updated last",
    "saving and loading": "the save itself: try an older one",
    "the interface (menus)": "interface mods: HUD, menu and widget mods",
    "actors (NPCs and creatures)": "mods that change the NPCs or creatures near you",
    "cell loading": "mods that change the place you were entering",
    "3D models (meshes and skeletons)": "mods that replace meshes, skeletons or bodies near you",
}


def leads(who):
    """The suspects worth a step: up to two that are part of the crash, then nearby ones of different sorts, three in all."""
    out = [s for s in who if s.strength == "direct"][:2]
    for s in who:
        if s.strength == "near" and len(out) < 3 and s.sort not in [x.sort for x in out if x.strength == "near"]:
            out.append(s)
    return out


def tell(crash, items, frames, names):
    """-> (what happened, [suspects, strongest first], [steps in order]), all as HTML."""
    who = suspects(crash, frames, items, names)
    lead = leads(who)
    steps = list(dict.fromkeys(x for s in lead for x in (s.steps if s.strength == "direct" else s.steps[-1:])))[:6]
    if getattr(crash, "patched", None) and not any(s.strength == "direct" for s in who):
        steps = [f"Check that every SKSE plugin is the build for Skyrim {crash.version}, starting with any you added or updated last. Installing "
                 "the LEANCrashHelper plugin names the DLL at the next crash."] + steps
    area = gamenames.system([names.function(f["f"], f["id"]) for f in frames]) if names else None
    if not steps and re.search(r"Total: 0\b", c.section(crash.text, "PLUGINS")):
        steps = ["The game had no plugin file loaded when it crashed, not even Skyrim.esm. If it crashes this way at every start, check in your mod "
                 "manager that the load order is there and no plugin misses a master, then turn off the mods with SKSE DLLs you added last."]
    if not steps:
        far = [s for s in who if s.strength == "far"]
        test = ([f"These mods' DLLs were active when it crashed: {', '.join('<b>' + e(s.name) + '</b>' for s in far if s.sort == 'dll')}. "
                 "Check that each is up to date, then turn them off one at a time to test."] if any(s.sort == "dll" for s in far) else [])
        steps = ([f"It happened in {area}. Test these first: {AREA[area]}."] if area else []) + test + [x for s in far for x in s.steps] + [
            "If you added, updated or removed a mod shortly before this, undo that first.",
            "If it crashes again, explain the new log too: with several logs in the folder the page ends with whether it is the same crash, "
            "and which mods changed just before it first happened."]
    return fault(crash, items, frames, names) + (f" It happened in {area}." if area and not steps[0].startswith("It happened") else ""), who, steps


def short(what, who, steps):
    """The verdict as one paragraph."""
    lead = leads(who)
    s = what + "".join(f" <b>{e(x.name)}</b> {x.why}" + (" (a lead, not proof)." if x.strength == "near" else ".")
                       for x in lead if e(x.name) not in what or ", in " in x.why)
    if not lead:
        far = [x for x in who if x.strength == "far"]
        outer = [x for x in far if x.why.startswith("was further out")]
        s += (f" The closest mod on the call stack is <b>{e(outer[0].name)}</b>{outer[0].why.removeprefix('was further out on the call stack')}: a place to start, not proof."
              if outer else "") + "".join(f" <b>{e(x.name)}</b> {x.why} (a weak lead)." for x in far if x not in outer) or " The log does not tie it to one mod."
    return s + " <b>What to do:</b> " + " ".join(f"{i}. {x}" for i, x in enumerate(steps, 1))
