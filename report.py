"""The crash explained for a person, as one HTML page in the game's and the modder's terms.

The kernel's path (which pointer was read from where) is renamed with CommonLibSSE-NG's class fields and the
game's singletons (gamenames.py), the log's live values are described ("two decimal numbers, not an address"),
and the records, plugin files and SKSE plugins near the crash come from the log itself.
"""
import html
import re
import struct

import leancrashhelper as c
import gamenames
import narrate
import plugins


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


def untag(v):
    return html.unescape(re.sub(r"<[^>]+>", "", v))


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
    elif root[0] in ("image", "anyimage"):
        text = "A table the game keeps at a fixed place."
    elif root[0] == "tls":
        text = "The running thread's own data."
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
            if f and f[2] not in ("ptr", "smartptr") and not gamenames.array_elem(f[1]) and names.parts(cur):
                text = f"It reads a field at +{o:#x} of the {cur}, or of a part inside it: the log does not tell which."
            elif f:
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


# ---------------------------------------------------------------- the page

def verdict_html(what, who, steps, said):
    """The top of every page: what happened, what points where and how strongly, and what to do."""
    said = ("<h2>The kernel's direct answer</h2><pre>" + html.escape("\n".join(said)) + "</pre>"
            + ("<p class=muted>Where the failing value came from, word for word as the kernel read it from the game's code; the text above is our "
               "reading of it and of the log. arg(rcx) is what the caller passed in rcx, [x+0x40] is what memory held at x+0x40, [image n] is the "
               "game's own variable at n, ret(n) and out(n) are what the call at n gave back, +? is an entry of a list, "
               "Sp is the stack, K(n) the number n, and I or 'made from' a number it does not follow. 'Checked' means the kernel worked out "
               "everything that function can do.</p>" if " = " in said[0] else ""))
    tie = {"direct": "Part of the crash itself", "near": "Nearby, a lead and not proof", "far": "A weak lead"}
    return (f'<div class="verdict"><b>In short:</b> {what}</div>'
            + ("<h2>What it points to</h2><ul>" + "".join(f"<li><b>{html.escape(s.name)}</b> {s.why}. <span class=muted>{tie[s.strength]}.</span></li>"
                                                           for s in who) + "</ul>" if who else "")
            + "<h2>What to do</h2><ol>" + "".join(f"<li>{x}</li>" for x in steps) + "</ol>" + said)


def write_short(path, crash):
    """The page and verdict when the kernel has nothing to trace: from the log alone."""
    told = narrate.tell(crash, [], [], None)
    if path:
        with open(path, "w", encoding="utf-8") as f:
            f.write(f"<!doctype html><meta charset=utf-8><title>Skyrim crash explained</title><style>{CSS}</style>"
                    f"<h1>Skyrim crash explained</h1><p class=muted>Skyrim {html.escape(crash.version or '')}. Built from a "
                    f"Crash Logger SSE log by LEANCrashHelper.</p>{verdict_html(*told, c.direct(crash, [], []))}")
    return untag(narrate.short(*told))


CSS = """body{font:15px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;color:#222}
h1{font-size:1.5rem}h2{font-size:1.15rem;margin-top:2rem;border-bottom:1px solid #ddd}h3{font-size:1rem}
.verdict{background:#fff4e5;border-left:4px solid #e8890c;padding:.8rem 1rem;font-size:1.05rem}
.val{color:#555;font-size:.9rem;margin:.2rem 0 .6rem}.rec{color:#444;font-size:.85rem;margin-left:1rem}
.tech{color:#999;font-size:.8rem}code{background:#f3f3f3;padding:0 .2rem}table{border-collapse:collapse}
td,th{padding:.15rem .6rem;border-bottom:1px solid #eee;text-align:left;font-size:.9rem}
pre{background:#f6f6f6;padding:.8rem;overflow-x:auto;font-size:.8rem}.muted{color:#777}"""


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


def write(path, crash, frames, at_fault, items, data=None):
    """Write the page to path (when given); return the verdict as plain text."""
    names = crash.names
    fn = lambda n: names.function(frames[n]["f"], frames[n]["id"]) or f"function {frames[n]['f']:x}"
    paths = {it["reg"]: game_path(it["path"], names, fn(it["m"])) for it in items if it["path"]}
    e = html.escape
    out = [f"<!doctype html><meta charset=utf-8><title>Skyrim crash explained</title><style>{CSS}</style>",
           "<h1>Skyrim crash explained</h1>",
           f'<p class=muted>{e(crash.exception or "")} in Skyrim {"VR" if crash.game == "SkyrimVR.exe" else "SE"} {e(crash.version or "")}. '
           "Built from a Crash Logger SSE log by LEANCrashHelper.</p>"]
    told = narrate.tell(crash, items, frames, names)
    out.append(verdict_html(*told, c.direct(crash, frames, items)))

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
        if probable and mod not in dlls and narrate.is_mod(mod, crash):
            dlls.append(mod)
    for mod, off, n, kind, into in getattr(crash, "hooks", []):
        out.append(f"<p>At the crash, <b>{e(into)}</b> had changed the game's code at {e(mod)}+{off:X} on the call stack "
                   f"into a {n}-byte {e(kind)} into itself (recorded by the LEANCrashHelper plugin).</p>")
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
    unproven = [fn(n) for n in sorted(used) if frames[n]["verdict"][0] == "refused" or frames[n]["verdict"][1]]
    if unproven:
        out.append(f"<li>Not fully proven yet: {e(', '.join(unproven))}. The path shown is one the code takes; an unchecked "
                   "call there could also have changed the value.</li>")
    out.append("<li>The kernel assumes objects stay alive while used, so it shows where a bad value was read, not who broke it.</li>")
    out.append("<li>Field and class names come from CommonLibSSE-NG, function names from it and the Address Library Database; "
               "both are community reverse engineering and can be wrong.</li></ul>")
    if path:
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(out) + "\n")
    return untag(narrate.short(*told))
