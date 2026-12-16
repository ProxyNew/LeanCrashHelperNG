"""The crash explained for a person, as one HTML page in the game's and the modder's terms.

The kernel's path (which pointer was read from where) is renamed with CommonLibSSE-NG's class fields and the
game's singletons (gamenames.py), the log's live values are described ("two decimal numbers, not an address"),
and the records, plugin files and SKSE plugins near the crash come from the log itself.
"""
import html
import re
import struct

import crashexplain as c
import gamenames
import plugins

SYSTEM_DLLS = re.compile(r"(?i)^(kernel32|kernelbase|ntdll|ucrtbase|vcruntime\d*|msvcp\d*|user32|win32u|gdi32|d3d11|dxgi|"
                         r"xaudio2_\d|combase|nv\w+|amd\w+|igd\w+|skse64_loader)\.(dll|exe)$")


# ---------------------------------------------------------------- values

def looks(v, base=None):
    """What a 64-bit value looks like, for a person."""
    if v == 0:
        return "null (0): there is no object here"
    if v < 0x10000:
        return f"a small number ({v}), not an address"
    canonical = v < 0x0000800000000000 or v >= 0xFFFF800000000000
    b4 = v.to_bytes(8, "little")[:4]
    if v < 1 << 32 and all(32 <= x < 127 for x in b4):
        return f"text ('{b4.decode()}'), not an address"
    f32 = struct.unpack("<f", struct.pack("<I", v))[0] if v < 1 << 32 else 0
    if v & 0xFFFF == 0 and 1e-4 < abs(f32) < 1e7:  # a round 4-byte float such as 1.0 (0x3F800000)
        return f"the number {f32:g} with a decimal point (a 4-byte float), not an address"
    if canonical and base and base <= v < base + 0x4000000:
        return "an address inside the game's executable (code or a global)"
    if canonical and v < 0x0000800000000000:
        return "a normal-looking address"
    hi, lo = v >> 32, v & 0xFFFFFFFF
    if all(x in (0xDDDDDDDD, 0xFEEEFEEE, 0xCDCDCDCD, 0xBAADF00D, 0xDEADBEEF) for x in (hi, lo)):
        return "a fill pattern that marks freed or never-set memory"
    f = [struct.unpack("<f", struct.pack("<I", x))[0] for x in (lo, hi)]
    if all(x == 0 or 1e-4 < abs(x) < 1e6 for x in f) and any(x != 0 for x in f):
        return f"two numbers with a decimal point ({f[0]:g} and {f[1]:g}), not an address"
    b = v.to_bytes(8, "little")
    if all(32 <= x < 127 for x in b):
        return f"text ('{b.decode()}'), not an address"
    return "not a valid address: the memory held something other than a pointer"


def number(v):
    """An integer register's value, for a person."""
    s32 = v - (1 << 32) if 0x80000000 <= v < (1 << 32) else None
    s64 = v - (1 << 64) if v >= 1 << 63 else None
    if s32 is not None or s64 is not None:
        return f"{s32 if s32 is not None else s64}: a negative number, which is never a valid index or count"
    return f"{v}"


def plain(rest):
    m = re.match(r"\(([^)]*)\)", rest or "")
    return m[1].strip() if m else ""


def logged_type(raw):
    """The class Crash Logger read from a live value's RTTI, or None."""
    t = plain(raw[1]) if raw else ""
    t = re.sub(r"^`anonymous namespace'::", "", t).rstrip("*").strip()
    return t if t and t not in ("void", "size_t", "char", "int", "float") else None


def own_lines(raw):
    """The lines Crash Logger printed about the value itself: the least indented ones (deeper lines describe a record
    it refers to, such as a reference's parent cell)."""
    lines = [d for d in (raw[2] if raw else []) if d.strip()]
    least = min((len(d) - len(d.lstrip()) for d in lines), default=0)
    return [d for d in lines if len(d) - len(d.lstrip()) == least]


def record_plugins(raw):
    """(defining plugin, winning plugin, every plugin that edits it) for a record Crash Logger printed under a value."""
    for d in own_lines(raw):
        m = re.match(r"\s*Modified by: (.+)$", d)
        if m:
            chain = [x.strip() for x in m[1].split("->")]
            return chain[0], chain[-1], chain
    files = [m[1] for d in own_lines(raw) for m in [re.match(r'\s*File: "([^"]+\.es[mpl])"', d)] if m]
    return (files[0], files[0], files[:1]) if files else None


def meshes(raw):
    return [m[1] for d in (raw[2] if raw else []) for m in [re.match(r'\s*File: "([^"]+\.nif)"', d, re.I)] if m]


def record_lines(raw):
    """The lines Crash Logger printed under a live value that matter to a modder."""
    keep = ("Name:", "Full Name:", "EditorID:", "FormID:", "FormType:", "File:", "Modified by:")
    return [d.strip() for d in (raw[2] if raw else []) if d.strip().startswith(keep)][:7]


def cap(s):
    return s[:1].upper() + s[1:]


def a(cls):
    if not cls:
        return "an object"
    return ("an " if cls[:1].upper() in "AEIOU" else "a ") + cls


def friendly(cls):
    p = gamenames.phrase(cls)
    return f"{cls} ({p})" if p else (cls or "")


# ---------------------------------------------------------------- the path in game terms

def game_path(chain, names, fn_name):
    """The kernel's chain as steps a modder can read: which object, which field, what it holds."""
    root, loads, _, rl = chain
    steps = []
    t = logged_type(rl)
    if root[0] == "load" and root[2] is not None and root[2] in names.globals:
        t = names.globals[root[2]]
        text = f"The game's {friendly(t)}: one shared object the game keeps at a fixed place."
    elif root[0] == "load":
        text = f"A value the game keeps at a fixed place (global {root[2]:x})." if root[2] is not None else "A global value."
    elif root[0] == "arg":
        text = f"{cap(a(friendly(t))) if t else 'A value'} that {fn_name} was given to work on."
    else:
        text = f"A value {fn_name} got from another function."
    steps.append({"text": text, "raw": rl, "tech": f"{root[0]} {root[1] if root[0] == 'arg' else ''}".strip()})
    mode = ("obj", t) if t else ("?", None)
    listed = None
    for o, lv in loads:
        kind, cur = mode
        nxt, note = ("?", None), None
        if kind == "obj" and o is not None:
            f = names.field(cur, o)
            if f:
                name, ftype, fkind, pt = f
                elem = gamenames.array_elem(ftype)
                if fkind == "ptr" and pt and gamenames.pointee(pt):  # a pointer to an array of pointers (NiTArray storage)
                    inner = gamenames.pointee(pt)
                    text = f"It reads <b>{name}</b> of the {cur}: the storage of a list of {friendly(inner)}."
                    nxt = ("arr", pt)
                    listed = f"one entry of the {name.split('.')[0]} list of {a(friendly(cur))}"
                elif fkind in ("ptr", "smartptr"):
                    text = f"It reads <b>{name}</b> of the {cur}, which points to {a(friendly(pt or gamenames.pointee(ftype)))}."
                    nxt = ("obj", pt or gamenames.pointee(ftype))
                elif elem:
                    text = f"It reads the list <b>{name}</b> of the {cur}: a list of {friendly(gamenames.pointee(elem) or elem)}."
                    nxt = ("arr", elem)
                    listed = f"one entry of the {name.split('.')[0]} list of {a(friendly(cur))}"
                else:
                    text = f"It reads <b>{name}</b> of the {cur} as a pointer, but CommonLib says that field holds {ftype}, not a pointer."
                    note = ("mismatch", cur, o, name, ftype)
            elif o == 0 and cur in names.poly:
                text = f"It reads the {cur}'s function table (vtable): every game object starts with the address of one."
                nxt = ("vt", cur)
            else:
                text = f"It reads a field at +{o:#x} of the {cur} that CommonLib does not name."
        elif kind == "arr":
            p = gamenames.pointee(cur)
            text = f"It takes one entry of that list: {a(friendly(p)) if p else 'an element'}."
            nxt = ("obj", p) if p else ("?", None)
        elif kind == "obj":
            text = f"It reads an entry of the {cur} at a position the code computes (an element of an array)."
        elif kind == "vt":
            text = f"It reads entry {o // 8} of that function table." if o is not None else "It reads an entry of that function table."
        else:
            text = f"It reads the pointer at +{o:#x} of that." if o is not None else "It reads an entry at a position the code computes."
        lt = logged_type(lv)
        if lt and lt != "void":
            nxt = ("obj", lt)  # the log's RTTI names the real class, which may be a subclass of CommonLib's
        steps.append({"text": text, "raw": lv, "tech": f"load at {'+' + hex(o) if o is not None else 'a computed offset'}",
                      "from": cur, "field": o, "note": note, "mode": nxt[0], "place": listed if kind == "arr" else None})
        mode = nxt
    return steps, mode


def verdict(crash, items, paths, names):
    """One sentence: what the game expected and what it found, in game terms."""
    if getattr(crash, "in_data", False):
        return (f"The game ran into {crash.game}+{crash.offset:X}, which is the game's data, not code. It got there "
                "by calling through a bad function pointer: an object whose function table was damaged or is gone, or a "
                "pointer that was never a function. The frames below show the last game code before the jump.")
    if getattr(crash, "patched", None):
        s, text = crash.patched
        inside = f"lands inside the game's instruction <code>{html.escape(text)}</code>, which starts at {s:x}" if s != crash.offset \
            else f"holds <code>{html.escape(text)}</code> in the game's own file"
        return (f"The game ran code that is not the game's own. At this address the log shows "
                + (f"<code>{html.escape(crash.insn)}</code>" if crash.insn else "no valid instruction") + ", "
                f"but the address {inside}. The game's code was changed in memory, almost always by an SKSE plugin "
                "patching it; a plugin made for a different game version patches the wrong place. "
                + (f"CrashExplainHooks found a {h[2]}-byte {h[3]} there into <b>{html.escape(h[4])}</b>: that plugin changed "
                   "this code, so check that it is the build for this game version."
                   if (h := next((h for h in getattr(crash, "hooks", []) if h[0] == crash.module and h[1] <= crash.offset < h[1] + h[2]), None))
                   else "The log does not say which plugin did it (CrashExplainHooks records that at the next crash): check "
                   "that every SKSE plugin is the build for this game version."))
    if crash.module is None and crash.offset < 0x10000:
        t = next((it for it in items if it["role"] in ("table", "function")), None)
        if t and t["reg"] in paths:
            steps, _ = paths[t["reg"]]
            obj = steps[-2].get("from") if len(steps) > 1 else None
            return (f"The game called a function through the function table of {a(friendly(obj)) if obj else 'an object'}, and the "
                    f"entry it used was empty ({crash.offset:#x}): the object was gone or never set up.")
        return f"The game called address {crash.offset:#x}: a function pointer it used was empty."
    acc = int(crash.access[1], 16) if crash.access else None
    if crash.exception == "EXCEPTION_SINGLE_STEP":
        return ("The game stopped on a CPU debug trap (a hardware breakpoint or single step), not on a bug: something set a "
                "debug breakpoint and nothing was there to handle it. That is a debugger, a trainer or cheat tool, or a mod "
                "that hooks the game through hardware breakpoints.")
    if crash.module == crash.game and (crash.insn or "").startswith("int3"):
        return ("The game ran into the filler bytes between two of its functions (int3). It got there by calling through a "
                "function pointer that points to the wrong place, or by returning to a damaged return address; the call "
                "stack below shows the code it came from.")
    if crash.module and ALLOCATORS.match(crash.module):
        return (f"The crash is inside the memory allocator <b>{html.escape(crash.module)}</b>. The allocator itself is rarely at "
                "fault: either the code that called it handed it a bad pointer (often a missing check in a mod's hook on that "
                "code), or some code damaged its records earlier by writing past the end of a block or freeing one twice.")
    if crash.module and crash.module != crash.game and not SYSTEM_DLLS.match(crash.module):
        return in_plugin(crash, acc)
    if crash.module and crash.module != crash.game and acc is not None and acc < 0x10000:
        return (f"{crash.module} used an object that does not exist: it read +{acc:#x} of an empty (null) pointer. "
                "What the game handed it is traced below.")
    neg = next((it for it in items if it["role"] == "index" and it["raw"] and number(it["raw"][0]).startswith("-")), None)
    base = next((it for it in items if it["role"] == "address" and it["reg"] in paths), None)
    if neg and base:
        last = paths[base["reg"]][0][-1]
        where = describe_step_place(last, names)
        stream = "BSStream" in where or "NiStream" in where
        why = (" The game was reading a mesh (.nif) file at the time, so a damaged or wrong-format mesh is the likely cause."
               if stream else " The index was computed wrongly, or the list changed while it was being read.")
        return f"The game read {where} with a negative index ({number(neg['raw'][0]).split(':')[0]}).{why}"
    for it in items:
        if it["reg"] not in paths or not it["raw"]:
            continue
        steps, _ = paths[it["reg"]]
        last, value = steps[-1], it["raw"][0]
        if len(steps) < 2:
            continue
        look = looks(value, crash.base)
        if last.get("note") and last["note"][0] == "mismatch":
            _, cls, o, name, ftype = last["note"]
            sib = names.siblings_with_pointer(cls, o)
            more = f" and {len(sib) - 4} more" if len(sib) > 4 else ""
            expect = (" Types that do keep a pointer there: " + ", ".join(f"{k} ({n})" for k, n in sib[:4]) + more + "." if sib else "")
            return (f"The code read the {name} field of {a(friendly(cls))} as a pointer, and found {look.split(',')[0]}. "
                    f"In {a(cls)} that field holds {ftype}, not a pointer, so the code is treating this object as a type "
                    f"it is not.{expect}")
        mesh = next((re.search(r'File: "([^"]+\.nif)"', d)[1] for s in steps for d in (s["raw"][2] if s["raw"] else [])
                     if re.search(r'File: "([^"]+\.nif)"', d)), None)
        winner = next((record_plugins(s["raw"])[1] for s in reversed(steps) if record_plugins(s["raw"])), None)
        in_mesh = (f" The object belongs to the mesh {mesh}" + (f", placed by a record the game takes from {winner}" if winner else "")
                   + "; a broken or mismatched copy of that mesh file is a likely source." if mesh else "")
        if 0 < value < 0x10000:
            return (f"The game read {describe_step_place(last, names)} expecting a pointer and found the small number "
                    f"{value}: the data there is not what the game expects.{in_mesh}")
        ref = next((s["raw"] for s in reversed(steps[:-1]) if s["raw"] and "TESObjectREFR" in (s["raw"][1] or "")), None)
        if value == 0 and ref and "objectReference" in describe_step_place(last, names):
            fid = next((m[1] for d in own_lines(ref) for m in [re.match(r"\s*FormID: (0x[0-9A-F]+)", d)] if m), "this reference")
            rp = record_plugins(ref)
            cell = re.search(r'EditorID: "([^"]+)"', "\n".join(ref[2]))
            return (f"The placed object {fid}" + (f" in the cell {cell[1]}" if cell else "") + " has no base object: the "
                    "record that says what it is (a lamp, a wall, an NPC) does not exist in this load order, and the game "
                    "crashed loading it." + (f" The game uses this object's version from <b>{html.escape(rp[1])}</b>." if rp else "")
                    + f" Open {fid} in xEdit to see the base object that version names. Usual causes: a patch built for "
                    "other versions of the mods it patches, or a mod removed while another plugin still places its objects.")
        if value == 0:
            return f"The game followed {describe_step_place(last, names)}, and it was empty (null): the object it should point to does not exist."
        if "not a valid address" in look or "fill pattern" in look:
            causes = (" The log cannot tell why; possible causes are that the object was deleted while still listed, that "
                      "something wrote over its memory, that another thread was changing it, or that it is not the "
                      "type the code expects.")
            if last.get("mode") == "vt" or last.get("field") == 0:
                holder = describe_holder(steps, names)
                return f"{holder} is broken: where its function table belongs there is {look.split(':')[0]}.{causes}"
            return f"The game read {describe_step_place(last, names)} and got something that is not a pointer.{causes}"
    return from_value(crash, items, paths)


def undecorate(sym):
    """A Microsoft C++ symbol's qualified name: ?GetActorBase@Actor@RE@@QEAA... -> RE::Actor::GetActorBase."""
    m = re.match(r"\?([^@?][^?]*?)@@", sym)
    return "::".join(reversed(m[1].split("@"))) if m else sym


def plugin_source(crash):
    """The plugin's own function nearest the crash, from the call stack's source lines -> (where it crashed, its own
    caller or None); library code (CommonLib, vcpkg, extern) is skipped to reach the plugin's own."""
    lines = re.findall(r"^\t\[\s*\d+\]\s+0x[0-9A-F]+\s+(\S+)\+[0-9A-F]+[^|\n]*\|\s*(\S.*?):(\d+) (\S+)\s*$", crash.text, re.M)
    own = [(f, n, s) for mod, f, n, s in lines if mod == crash.module]
    if not own:
        return None, None
    lib = re.compile(r"(?i)[\\/](extern|vcpkg|buildtrees|commonlib\w*|external|third_?party)[\\/]")
    word = lambda f, n, s: f"{undecorate(s)} ({re.split(r'[\\/]', f)[-1]}:{n})"
    first = word(*own[0])
    mine = next((x for x in own if not lib.search(x[0])), None)
    return first, (word(*mine) if mine and mine is not own[0] else None)


def in_plugin(crash, acc):
    """The verdict for a crash inside an SKSE plugin's own code."""
    s = f"The crash happened in the SKSE plugin <b>{html.escape(crash.module)}</b>'s own code, not in the game's."
    first, mine = plugin_source(crash)
    if first:
        s += f" It was in {html.escape(first)}" + (f", called from the plugin's {html.escape(mine)}" if mine else "") + "."
    regs = [r for r, role in c.operand_regs(crash.insn or "") if role == "address" and r in crash.regs]
    if regs:
        v = crash.regs[regs[0]][0]
        what = "null (0): an object that does not exist" if v == 0 else looks(v, crash.base).split(":")[0]
        what = "a value that is " + what if what.startswith("not ") else what
        what = f"{v:#x}, an address with nothing readable at that spot" if what.startswith(("a normal-looking", "an address inside")) else what
        s += f" It used {regs[0]} as a pointer, and it held {what}."
    elif acc is not None and acc < 0x10000:
        s += " It read through an empty (null) pointer."
    objs = []
    for r, raw in crash.regs.items():
        ty = logged_type(raw)
        if ty and re.fullmatch(r"[A-Za-z_][\w:]*", ty) and ty not in objs:
            objs.append(ty)
    if objs:
        s += " Objects in its registers: " + ", ".join(html.escape(o) for o in objs[:5]) + "."
    return s + (" Most often the plugin itself is at fault (a bug, or a build for another game version), but it can also "
                "crash on bad data that the game or another mod handed it. Update it first; if it still crashes, report it to "
                "its author with this log.")


ALLOCATORS = re.compile(r"(?i)^(tbbmalloc|mimalloc\w*|jemalloc\w*|rpmalloc\w*)\.dll$")


def cxx_exception(crash):
    return (f"A C++ exception was thrown and nothing caught it, so the game closed. It was thrown by "
            f"<b>{html.escape(crash.thrower)}</b>: that module hit an error it reports this way (a failed check, a missing "
            "file or a bad value) and did not handle it. Update it; if it still happens, report it to its author with this log.")


def write_short(path, crash, v):
    with open(path, "w", encoding="utf-8") as f:
        f.write(f"<!doctype html><meta charset=utf-8><title>Skyrim crash explained</title><style>{CSS}</style>"
                f"<h1>Skyrim crash explained</h1><p class=muted>Skyrim SE {html.escape(crash.version or '')}. Built from a "
                f'Crash Logger SSE log by CrashExplain.</p><div class="verdict"><b>In short:</b> {v}</div>')


def writes(crash):
    """Whether the crashing instruction writes its memory operand."""
    if crash.access:
        return crash.access[0] == "write"
    m = re.match(r"(?:lock )?(\w+)\s+(?:\w+ ptr )?\[", crash.insn or "")
    return bool(m) and m[1] not in ("cmp", "test", "call", "jmp", "push", "bt", "ucomiss", "comiss")


def from_value(crash, items, paths):
    """The verdict the log's values alone support, when no traced path gave a better one."""
    it = next((i for i in items if i["role"] in ("address", "table", "function") and i["raw"]), None)
    if not it and crash.module == crash.game:  # no kernel state at the fault: the log's register alone
        r = next((r for r, role in c.operand_regs(crash.insn or "") if role == "address" and r in crash.regs), None)
        it = r and {"reg": r, "raw": crash.regs[r], "w": None}
    if crash.module == crash.game:
        ops = c.operand_regs(crash.insn or "")
        idx = next((r for r, role in ops if role == "index" and r in crash.regs), None)
        if idx and crash.regs[idx][0] >= 0x1000000:
            iv = crash.regs[idx][0]
            what = looks(iv).split(":")[0] if not number(iv).startswith("-") else "a negative number"
            what = "a value no count reaches" if what.startswith(("a normal-looking", "an address")) else what
            return (f"The index the game used ({idx}) held {iv} ({what}): far past the end of any list, so the entry it "
                    "read is not real memory. The index was computed wrongly or read from memory that holds something else.")
        if it and crash.base and crash.base <= it["raw"][0] < crash.base + 0x4000000 and writes(crash):
            return (f"The game tried to write through {it['reg']}, which points into its own read-only code or constant data "
                    f"({crash.game}+{it['raw'][0] - crash.base:X}). The code was handed a fixed, built-in object instead of one it "
                    "can change, so it took the wrong object.")
    if not it:
        return None
    v, look = it["raw"][0], looks(it["raw"][0], crash.base)
    origin = (" Where it came from is traced below." if it["reg"] in paths else
              " The kernel could not settle where it came from; the possible sources are listed below." if it["w"] else
              " The log does not show where it came from.")
    held = f"The register the game used as a pointer ({it['reg']}) held"
    if v == 0:
        return f"The game used an object that does not exist: the register it used as a pointer ({it['reg']}) was null (0).{origin}"
    if v < 0x10000:
        return f"{held} the small number {v} where an object's address belongs: the data it came from is not what the game expects.{origin}"
    if look.startswith("a normal-looking") or look.startswith("an address inside"):
        return (f"{held} {v:#x}, which looks like an address, but nothing readable was there. Possible causes: the "
                "object it pointed to is gone, the pointer was written over, or the offset added to it was wrong." + origin)
    return (f"{held} {look.split(':')[0]}. Possible causes: the object holding it was deleted or written over, another "
            f"thread was changing it, or the code is treating it as a type it is not.{origin}")


def describe_step_place(step, names):
    cls, o = step.get("from"), step.get("field")
    if step.get("place"):
        return step["place"]
    if cls and o is None:
        return f"an entry of {a(friendly(cls))}"
    if cls and o is not None:
        f = names.field(cls, o)
        if f:
            return f"the {f[0]} of {a(friendly(cls))}"
        return f"the field at +{o:#x} of {a(friendly(cls))}"
    return "a field of an object"


def describe_holder(steps, names):
    """'The placed object in the NavMeshObstacleManager's pendingRefs list' for the object a broken step read."""
    obj = steps[-1].get("from")
    if len(steps) >= 3 and steps[-2].get("mode") == "obj" and steps[-3].get("mode") == "arr":
        lst = steps[-3]
        f = names.field(lst["from"], lst["field"]) if lst.get("from") and lst.get("field") is not None else None
        if f:
            return f"{cap(a(friendly(obj)))} in the {lst['from']}'s {f[0]} list"
    return cap(a(friendly(obj))) if obj else "An object"


# ---------------------------------------------------------------- the page

CSS = """body{font:15px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;color:#222}
h1{font-size:1.5rem}h2{font-size:1.15rem;margin-top:2rem;border-bottom:1px solid #ddd}h3{font-size:1rem}
.verdict{background:#fff4e5;border-left:4px solid #e8890c;padding:.8rem 1rem;font-size:1.05rem}
.val{color:#555;font-size:.9rem;margin:.2rem 0 .6rem}.rec{color:#444;font-size:.85rem;margin-left:1rem}
.tech{color:#999;font-size:.8rem}code{background:#f3f3f3;padding:0 .2rem}table{border-collapse:collapse}
td,th{padding:.15rem .6rem;border-bottom:1px solid #eee;text-align:left;font-size:.9rem}
details pre{background:#f6f6f6;padding:.8rem;overflow-x:auto;font-size:.8rem}.muted{color:#777}"""


def relevant_records(text):
    """Records Crash Logger found near the crash: (type, name, form ID, file)."""
    out = []
    for m in re.finditer(r'^\t\S+: \(([^)]+)\)\s*(?:"([^"]*)")?\s*(?:\[(0x[0-9A-F]+)\])?\s*(?:\("([^"]+)"\))?', c.section(text, "POSSIBLE RELEVANT OBJECTS"), re.M):
        if m[3] or m[2]:
            row = (m[1].rstrip("*"), m[2] or "", m[3] or "", m[4] or "")
            if row not in out:
                out.append(row)
    return out


def value_html(raw, base, integer=False):
    if not raw:
        return ""
    v = raw[0]
    what = number(v) if integer else looks(v, base)
    t = logged_type(raw)
    head = f"Value in the log: <code>{v:#x}</code>" + (f", {html.escape(friendly(t))}" if t else f": {html.escape(what)}")
    recs = "".join(f'<div class="rec">{html.escape(x)}</div>' for x in record_lines(raw) if not x.startswith("Modified by"))
    rp = record_plugins(raw)
    if rp:
        first, last, chain = rp
        edits = f", edited by {len(chain)} plugins" if len(chain) > 2 else ""
        recs += (f'<div class="rec">The game uses the version from <b>{html.escape(last)}</b>'
                 + (f" (the record comes from {html.escape(first)}{edits})" if last != first else "") + ".</div>")
    return f'<div class="val">{head}</div>{recs}'


def papyrus_call(crash, frame_names):
    """A crash under a Papyrus native: which native, which script called it and that script's plugin, from the log."""
    cut = next((i for i, n in enumerate(frame_names) if "NativeFunctionBase::Call" in n), None)
    if cut is None:
        return ""
    native = next((n for n in frame_names[:cut] if not n.startswith("function ") and "(unnamed" not in n), None)
    m = re.search(r'^\s*(.+?) - "([^"]+\.psc)" Line', crash.text, re.M)
    s = f" It happened inside the Papyrus native function <b>{html.escape(native)}</b>" if native else " It happened inside a Papyrus native function"
    if m:
        s += f", called by the script <b>{html.escape(m[2])}</b> ({html.escape(m[1])})"
        fid = re.search(r"\(([0-9A-F]{8})\)", m[1])
        if fid:
            light = fid[1].startswith("FE")
            key = f"FE:\\s*0*{int(fid[1][2:5], 16):X}" if light else f"\\s*{fid[1][:2]}"
            pm = re.search(rf"^\t\[{key}\]\s+(.+?)\s*$", c.section(crash.text, "PLUGINS"), re.M)
            if pm:
                s += f", from <b>{html.escape(pm[1])}</b>"
    return s + (". The script handed the game something it could not use: the mod that has that script is the one to "
                "update or report this to.")


def write(path, crash, frames, at_fault, items, data=None):
    """Write the page to path (when given); return the verdict as plain text."""
    names = gamenames.Names(crash.version)
    fn = lambda n: names.function(frames[n]["f"], frames[n]["id"]) or f"function {frames[n]['f']:x}"
    paths = {it["reg"]: game_path(it["path"], names, fn(it["m"])) for it in items if it["path"]}
    e = html.escape
    out = [f"<!doctype html><meta charset=utf-8><title>Skyrim crash explained</title><style>{CSS}</style>",
           "<h1>Skyrim crash explained</h1>",
           f'<p class=muted>{e(crash.exception or "")} in Skyrim {"VR" if crash.game == "SkyrimVR.exe" else "SE"} {e(crash.version or "")}. '
           "Built from a Crash Logger SSE log by CrashExplain.</p>"]
    v = verdict(crash, items, paths, names)
    if v and crash.module == crash.game:
        v += papyrus_call(crash, [fn(n) for n in range(len(frames))])
    if v:
        out.append(f'<div class="verdict"><b>In short:</b> {v}</div>')

    out.append("<h2>What the game was doing</h2><ul>")
    chain_names = [s.get("from") for p in paths.values() for s in p[0]] + [fn(n) for n in range(len(frames))]
    sysname = gamenames.system(chain_names)
    if sysname:
        out.append(f"<li>The part of the game it happened in: <b>{e(sysname)}</b>.</li>")
    act = {"read": "reading memory", "write": "writing memory", "execute": "running code"}.get((crash.access or ("",))[0], "running")
    if crash.module is None:
        out.append(f"<li>The game jumped to address <code>{crash.offset:#x}</code>, where there is no code, from "
                   f"<b>{e(fn(0))}</b>.</li>")
    elif at_fault:
        out.append(f"<li>It crashed in the game's own code, in <b>{e(fn(0))}</b>, while {act}.</li>")
    else:
        out.append(f"<li>It crashed inside <b>{e(crash.module)}</b> while {act}. The game code that called into it is "
                   f"<b>{e(fn(0))}</b>.</li>")
    if len(frames) > 1:
        out.append("<li>How the game got there (innermost first): " + " &larr; ".join(e(fn(n)) for n in range(min(len(frames), 6))) + "</li>")
    out.append("</ul>")

    for it in items:
        if it["role"] == "argument" and not it["path"] and not it["raw"]:
            continue
        role = {"address": "the address the crashing instruction used", "index": "the index into it",
                "function": "the function it called", "argument": f"a value the game passed into {crash.module}",
                "table": "the function table the call went through"}[it["role"]]
        out.append(f"<h2>Where {e(role)} came from</h2>")
        if it["reg"] in paths:
            out.append("<ol>")
            for s in paths[it["reg"]][0]:
                out.append(f"<li>{s['text']}{value_html(s['raw'], crash.base)}</li>")
            out.append("</ol>")
            if it["raw"] and it["raw"] is not paths[it["reg"]][0][-1]["raw"]:
                out.append(value_html(it["raw"], crash.base))
        elif it["w"] and it["w"][0] == "at" and it["role"] != "index":
            alts = c.value_words(it["w"], fn(it["m"])).split(" or ")
            out.append("<p>The kernel found more than one possible source and cannot tell which one it was:</p><ul>"
                       + "".join(f"<li>{e(x)}</li>" for x in alts) + "</ul>")
            if it["raw"]:
                out.append(value_html(it["raw"], crash.base))
        elif it["raw"]:
            out.append("<p>A number, not a pointer; the kernel does not trace where numbers are computed.</p>")
            out.append(value_html(it["raw"], crash.base, integer=True))
        else:
            out.append("<p class=muted>The kernel could not follow this value back to an object.</p>")

    out.append("<h2>Mods and records near the crash</h2>")
    dlls = []
    for _, probable, mod, _, _ in crash.frames:
        if probable and mod != crash.game and mod not in dlls and not SYSTEM_DLLS.match(mod):
            dlls.append(mod)
    for mod, off, n, kind, into in getattr(crash, "hooks", []):
        out.append(f"<p>At the crash, <b>{e(into)}</b> had changed the game's code at {e(mod)}+{off:X} on the call stack "
                   f"into a {n}-byte {e(kind)} into itself (recorded by CrashExplainHooks).</p>")
    out.append("<p>SKSE plugins and other DLLs on the call stack: " + (", ".join(f"<b>{e(d)}</b>" for d in dlls) or "none") + ".</p>")
    on_path = [s["raw"] for p in paths.values() for s in p[0] if s["raw"]]
    editors = list(dict.fromkeys(x for raw in on_path for x in (record_plugins(raw) or (None, None, []))[2]))
    if editors:
        out.append("<p>Plugins that edit the records on the crash path (last one wins): " + " &rarr; ".join(f"<b>{e(x)}</b>" for x in editors) + ".</p>")
    if data:
        out.append("<h2>Your files</h2><ul>")
        for nif in dict.fromkeys(n for raw in on_path for n in meshes(raw)):
            loose, arcs = plugins.mesh_source(data, nif)
            src = ("a loose file in Data\\meshes, which overrides " + (", ".join(arcs) if arcs else "nothing else") if loose
                   else ("the archive " + arcs[-1] + (" (also in " + ", ".join(arcs[:-1]) + ")" if len(arcs) > 1 else "")) if arcs
                   else "no file this tool can find (under a mod manager, point --data at the folder the game sees)")
            out.append(f"<li>The mesh <b>{e(nif)}</b> comes from {e(src)}.</li>")
        out.append("</ul>")
    recs = relevant_records(crash.text)
    if recs:
        out.append("<p>Records and objects Crash Logger found nearby (they may or may not be involved):</p><table>"
                   "<tr><th>What</th><th>Name</th><th>Form ID</th><th>Plugin</th></tr>")
        for t, n, fid, f in recs[:12]:
            out.append(f"<tr><td>{e(friendly(t))}</td><td>{e(n)}</td><td>{e(fid)}</td><td>{e(f)}</td></tr>")
        out.append("</table>")

    out.append("<h2>How sure is this</h2><ul>")
    lined = sum(1 for fr in frames if fr["rsp"] is not None)
    out.append(f"<li>The steps are read from the game's code by the EffectMap kernel; the values are the log's. "
               f"{lined} of {len(frames)} game functions on the call stack matched the logged stack.</li>")
    used = {0} | {n for it in items for n in it["hops"]}
    unproven = [fn(n) for n in sorted(used) if frames[n]["verdict"][0] == "refused" or "what image" in frames[n]["verdict"][1]]
    if unproven:
        out.append(f"<li>Not fully proven yet: {e(', '.join(unproven))}. The path shown is one the code takes; an unchecked "
                   "call there could also have changed the value.</li>")
    out.append("<li>The kernel assumes objects stay alive while used, so it shows where a bad value was read, not who broke it.</li>")
    out.append("<li>Field and class names come from CommonLibSSE-NG, function names from it and the Address Library Database; "
               "both are community reverse engineering and can be wrong.</li></ul>")
    if path:
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(out) + "\n")
    return html.unescape(re.sub(r"<[^>]+>", "", v)) if v else None
