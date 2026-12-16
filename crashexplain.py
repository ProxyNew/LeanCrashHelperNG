"""Explain a Crash Logger SSE log of Skyrim SE 1.6.1170 with the EffectMap kernel.

    python -I crashexplain.py <crash log> [--exe <unpacked SkyrimSE.exe>]

The exe defaults to the environment variable CRASHEXPLAIN_EXE. The kernel (kernel/, built with cargo) works out what
every register held at the faulting instruction and at each call of the call stack, in terms of the function's own
arguments; this tool joins those statements frame by frame into a path from the bad value back to where it came from,
and puts the live values and types from the log beside them.
"""
import argparse
import bisect
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
KERNEL = os.path.join(HERE, "kernel", "target", "release", "effectkernel.exe" if os.name == "nt" else "effectkernel")
FUNCTIONS = os.path.join(HERE, "data", "functions-1.6.1170.txt")
AXIOMS = os.path.join(HERE, "data", "axioms-1170.tsv")
CACHE = os.path.join(HERE, "cache", "facts.bin")  # every fact of the game, from build()
VERSION = "1.6.1170"
GAME = "SkyrimSE.exe"
REGS = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
ARGS = ["rcx", "rdx", "r8", "r9"]


# ---------------------------------------------------------------- the crash log

class Crash:
    def __init__(self, text):
        self.version = (re.search(r"^Skyrim (?:SSE|VR) v([\d.]+)", text, re.M) or [None, None])[1]
        m = re.search(r'^Unhandled exception "([^"]+)" at 0x[0-9A-Fa-f]+ (\S+)\+([0-9A-Fa-f]+)\s*(.*)$', text, re.M)
        self.exception, self.module, self.offset, self.insn = (m[1], m[2], int(m[3], 16), m[4].strip()) if m else (None,) * 4
        m = re.search(r"^Access Violation: Tried to (\w+) memory at (0x[0-9A-Fa-f]+)", text, re.M)
        self.access = (m[1], m[2]) if m else None
        self.frames = []  # (index, probable, module, offset)
        self.base = None  # where the game's image is loaded
        for m in re.finditer(r"^\s*\[\s*(\d+)\]\[([PS])\]\s+(0x[0-9A-Fa-f]+)\s+(\S+)\+([0-9A-Fa-f]+)(?: -> (\d+)\+)?", section(text, "CALL STACK"), re.M):
            self.frames.append((int(m[1]), m[2] == "P", m[4], int(m[5], 16), m[6]))
            if m[4] == GAME:
                self.base = int(m[3], 16) - int(m[5], 16)
        self.regs = {}  # name: (value, what the log says of it, detail lines)
        for name, value, rest, detail in entries(section(text, "REGISTERS"), r"([A-Z0-9]{2,3})"):
            self.regs[name.lower()] = (value, rest, detail)
        self.stack = {}  # offset from rsp: (value, what the log says, detail)
        for off, value, rest, detail in entries(section(text, "STACK"), r"\[RSP\+([0-9A-F]+)\s*\]"):
            self.stack[int(off, 16)] = (value, rest, detail)


def section(text, title):
    m = re.search(r"^" + re.escape(title) + r".*?:\s*$(.*?)(?=^\S|\Z)", text, re.M | re.S)
    return m[1] if m else ""


def entries(body, key):
    """Lines '<key> 0x<value> <rest>' of a section, each with the deeper-indented lines under it."""
    out = []
    for line in body.splitlines():
        m = re.match(r"^\t" + key + r"\s+(0x[0-9A-Fa-f]+)\s*(.*)$", line)
        if m:
            out.append([m[1], int(m[2], 16), m[3].strip(), []])
        elif out and line.startswith("\t\t") and line.strip():
            out[-1][3].append(line.strip())
    return [tuple(x) for x in out]


def plain(rest):
    """What the log says of a value, shortened: the type in brackets and the name of a form."""
    m = re.match(r"\(([^)]*)\)", rest)
    return m[1] if m else rest


def named(detail):
    keep = [d for d in detail if re.match(r"(Name|FormID|EditorID|FormType|File):", d)]
    return ", ".join(keep[:4])


# ---------------------------------------------------------------- the executable

def functions():
    return sorted(int(l.split()[0], 16) for l in open(FUNCTIONS) if l.strip())


def owner(fs, rva):
    k = bisect.bisect_right(fs, rva) - 1
    return fs[k] if k >= 0 else None


# ---------------------------------------------------------------- the kernel

def run(args, check=True):
    r = subprocess.run([KERNEL] + args, capture_output=True, text=True)
    if check and r.returncode:
        sys.exit("the kernel failed: " + r.stderr.strip()[-500:])
    return r.stdout


def call_before(exe_path, f, ret):
    """The instruction that ends at the return address ret, if f's code decodes to it straight from its start."""
    last = None
    for line in run(["dis", exe_path, f"{f:x}", f"{ret:x}"]).splitlines():
        m = re.match(r"([0-9a-f]+): (.*)$", line)
        if m:
            last = (int(m[1], 16), m[2].strip())
    return last if last and last[1].startswith("call") else None


def build(exe_path):
    """Check the whole game once and keep every fact in CACHE: about a minute, once per executable."""
    os.makedirs(os.path.dirname(CACHE), exist_ok=True)
    print("Checking the whole game once (about a minute); later logs reuse it.", file=sys.stderr)
    d = os.path.dirname(CACHE)
    run(["all", exe_path, FUNCTIONS, os.path.join(d, "facts.tsv"), os.path.join(d, "refused.tsv"), f"axioms={AXIOMS}", "jobs=3", f"save={CACHE}"])


def states(exe_path, shown, sites):
    """The kernel's answer on the functions and its states at the sites, with the saved facts for their callees ->
    ({site: (depth, {register or slot offset: value})}, {function: (kind or 'refused', reason)})."""
    if not os.path.exists(CACHE):
        build(exe_path)
    out = run(["at", exe_path, CACHE, f"axioms={AXIOMS}", "show=" + ",".join(f"{f:x}" for f in shown),
               "at=" + ",".join(f"{s:x}" for s in sites), "loose"])
    got, verdict, cur = {}, {}, None
    for line in out.splitlines():
        m = re.match(r"([0-9a-f]+)\t(\w+)\t?(.*)$", line)
        if m:
            verdict[int(m[1], 16)] = (m[2], m[3])
            continue
        m = re.match(r"  at ([0-9a-f]+): .*\(depth ([0-9a-f]+)\)$", line)
        if m:
            cur = got.setdefault(int(m[1], 16), (int(m[2], 16), {}))[1]
            continue
        m = re.match(r"    (\[([+-]0x[0-9a-f]+)\]|\w+)\s+(.*)$", line)
        if m and cur is not None:
            cur[int(m[2], 16) if m[2] else m[1]] = m[3].strip()
    return got, verdict


# ---------------------------------------------------------------- what a value is, in words

def parse_place(s, i=0):
    """One place of the kernel's printing at s[i:] -> (place, next index). A place is ('arg', r), ('image', rva),
    ('load', place, offset or None), ('reach', place), ('or', [places]), ('ret', site), ('out', site, off),
    ('tls',) or ('text', s)."""
    for pat, make in ((r"arg\(([\w+]+)\)", lambda m: ("arg", m[1])), (r"image ([0-9a-f]+)", lambda m: ("image", int(m[1], 16))),
                      (r"ret\(([0-9a-f]+)\)", lambda m: ("ret", int(m[1], 16))), (r"out\(([0-9a-f]+),([^)]*)\)", lambda m: ("out", int(m[1], 16), m[2])),
                      (r"thread-local", lambda m: ("tls",)), (r"image(?![ \w])", lambda m: ("anyimage",))):
        m = re.compile(pat).match(s, i)
        if m:
            return make(m), m.end()
    if s.startswith("[image ", i):
        m = re.compile(r"\[image ([0-9a-f]+|\?)\]").match(s, i)
        return ("load", ("image", 0), None if m[1] == "?" else int(m[1], 16)), m.end()
    if s.startswith("[", i):
        p, j = parse_place(s, i + 1)
        o, j = parse_off(s, j)
        return ("load", p, o), j + 1  # the ]
    if s.startswith("reach(", i):
        p, j = parse_place(s, i + 6)
        return ("reach", p), j + 1
    if s.startswith("(", i):
        alts, j = [], i + 1
        while True:
            p, j = parse_place(s, j)
            alts.append(p)
            if s.startswith(" or ", j):
                j += 4
                continue
            return ("or", alts), j + 1
    raise ValueError(s[i:])


def parse_off(s, i):
    m = re.compile(r"\+\?|[+-]0x[0-9a-f]+").match(s, i)
    if not m:
        return 0, i
    return (None if m[0] == "+?" else int(m[0], 16)), m.end()


def parse_value(s):
    """A value printed by the kernel -> ('at', place, offset) for a pointer, else ('other', text)."""
    try:
        p, j = parse_place(s)
        o, j = parse_off(s, j)
        if j == len(s):
            return ("at", p, o)
    except (ValueError, TypeError, IndexError):
        pass
    return ("other", s)


def subst(p, args):
    """The place p with each ('arg', r) replaced by what args says r was: a value ('at', place, offset)."""
    k = p[0]
    if k == "arg":
        v = args.get(p[1])
        if v and v[0] == "at" and v[2] == 0:
            return v[1]
        if v and v[0] == "at":
            return ("plus", v[1], v[2])  # an argument that pointed into an object, not at its start
        return ("unknown-arg", p[1], v[1] if v else "not known")
    if k == "load":
        q = subst(p[1], args)
        if q[0] == "plus":
            return ("load", q[1], None if q[2] is None or p[2] is None else q[2] + p[2])
        return ("load", q, p[2])
    if k == "reach":
        return ("reach", subst(p[1], args))
    if k == "or":
        return ("or", [subst(x, args) for x in p[1]])
    return p


def has_args(p):
    if p[0] == "arg":
        return True
    if p[0] in ("load", "reach", "plus"):
        return has_args(p[1])
    if p[0] == "or":
        return any(has_args(x) for x in p[1])
    return False


def hexo(o):
    return "+?" if o is None else (f"+{o:#x}" if o >= 0 else f"-{-o:#x}")


def words(p, frame_name):
    """A place in words, from its root outward."""
    k = p[0]
    if k == "arg":
        return f"argument {p[1]} of {frame_name}"
    if k == "image":
        return f"global {p[1]:x}"
    if k == "load":
        if p[1] == ("image", 0):
            return f"the pointer in global {p[2]:x}" if p[2] is not None else "a pointer in a global"
        inner = words(p[1], frame_name)
        return f"the pointer at {hexo(p[2])} of {inner}" if p[2] is not None else f"a pointer at an unknown offset of {inner}"
    if k == "reach":
        return f"something reached from {words(p[1], frame_name)} through more loads"
    if k == "or":
        return " or ".join(words(x, frame_name) for x in p[1])
    if k == "ret":
        return f"what the call at {p[1]:x}{TARGETS.get(p[1], '')} returned"
    if k == "out":
        return f"what the call at {p[1]:x} left in a local"
    if k == "tls":
        return "the thread's thread-local block"
    if k == "anyimage":
        return "some global"
    if k == "plus":
        return f"{words(p[1], frame_name)} {hexo(p[2])}"
    if k == "unknown-arg":
        return f"argument {p[1]}, which the caller passed as: {p[2]}"
    return str(p)


TARGETS = {}  # call site: " (of <target>)", filled by explain()


def value_words(v, frame_name):
    if v[0] == "at":
        base = words(v[1], frame_name)
        return base if v[2] == 0 else (f"somewhere inside {base}" if v[2] is None else f"{base} {hexo(v[2])}")
    t = v[1]
    if t == "I" or t.startswith("an integer"):
        return "an integer (a count, index or flag; the kernel tracks no more of it)"
    if t.startswith("K("):
        return f"the constant {t[2:-1]}"
    if t.startswith("Sp("):
        return f"the address of a local of {frame_name}"
    if t.startswith("entry "):
        return f"{t[6:]} as it was when the function was entered"
    return f"not a pointer the kernel follows ({t})"


# ---------------------------------------------------------------- the report

def live(value, rest, detail):
    what = plain(rest)
    name = named(detail)
    return f"{value:#x}" + (f" {what}" if what else "") + (f" [{name}]" if name else "")


def operand_regs(insn):
    m = re.search(r"\[([^\]]+)\]", insn)
    return [r for r in re.findall(r"\b(r\w+|e\w\w)\b", m[1]) if r in REGS] if m else []


def explain(crash, exe_path):
    if crash.version != VERSION:
        return [f"Not explained: the log is from Skyrim {crash.version}; the kernel's data is for {VERSION} only."]
    fs = functions()
    first = next((k for k, fr in enumerate(crash.frames) if fr[1] and fr[2] == GAME), None)
    if first is None or crash.base is None:
        return [f"Not explained: no probable frame of the call stack is in {GAME}."]
    at_fault = first == 0 and crash.module == GAME
    frames = []  # the run of probable game frames from the first: {f, site, id}
    for k in range(first, len(crash.frames)):
        _, probable, mod, off, fid = crash.frames[k]
        if not probable or mod != GAME:
            break
        f = owner(fs, off)
        site = off if (k == 0 and at_fault) else (call_before(exe_path, f, off) or [None])[0]
        if f is None or site is None:
            break
        frames.append({"f": f, "site": site, "id": fid, "ret": off})
    if not frames:
        return ["Not explained: the first game frame's return address does not follow a call the kernel can decode."]
    got, verdict = states(exe_path, [x["f"] for x in frames], [x["site"] for x in frames])
    for site in set(re.findall(r"ret\(([0-9a-f]+)\)", repr(got))):  # name the callee of each call whose result is used
        m = re.search(r"^[0-9a-f]+: call (.*)$", run(["dis", exe_path, site, f"{int(site, 16) + 16:x}"]), re.M)
        if m:
            t = re.sub(r"0x14([0-9a-f]{7})\b", lambda x: x[1].lstrip("0") or "0", m[1])
            TARGETS[int(site, 16)] = f" (of {t})"
    # each frame's stack pointer as an offset into the log's STACK section, while the return addresses line up there
    for n, fr in enumerate(frames):
        fr["depth"], fr["vals"] = got.get(fr["site"], (None, {}))
        fr["verdict"] = verdict.get(fr["f"], ("refused", "no answer"))
        if n == 0:  # outside the game, the first game frame begins above the slot that holds its return address
            ret = next((o for o, e in sorted(crash.stack.items()) if e[0] == crash.base + fr["ret"]), None)
            fr["rsp"] = 0 if at_fault else (None if ret is None else ret + 8)
            fr["live"] = {r: live(*crash.regs[r]) for r in crash.regs} if at_fault else {}
            continue
        prev = frames[n - 1]
        fr["rsp"], fr["live"] = None, {}
        if prev["rsp"] is None or prev["depth"] is None:
            continue
        slot = crash.stack.get(prev["rsp"] + prev["depth"])
        if slot is None or slot[0] != crash.base + fr["ret"]:
            continue
        fr["rsp"] = prev["rsp"] + prev["depth"] + 8
        for key, v in prev["vals"].items():  # what the callee saved of the caller's registers
            e = crash.stack.get(prev["rsp"] + key) if isinstance(key, int) and v.startswith("entry ") else None
            if e:
                fr["live"][v[6:]] = live(*e)
    return report(crash, frames, at_fault)


def lift(v, frames, n):
    """A value of frame n, rewritten frame by frame into the terms of the outermost frame it can reach.
    -> (value, frame it is in, steps [(frame, what the caller passed)])."""
    steps = []
    while n + 1 < len(frames) and frames[n + 1]["depth"] is not None:
        caller = frames[n + 1]["vals"]
        if v[0] == "other" and v[1].startswith("entry "):
            w = parse_value(caller.get(v[1][6:], "?"))
        elif v[0] == "at" and has_args(v[1]):
            args = {r: parse_value(caller[r]) for r in ARGS if r in caller}
            for x in range(0x28, 0x88, 8):  # a stack argument at entry+x is the caller's slot at x-8 before the call
                if x - 8 in caller:
                    args[f"stk+{x:x}"] = parse_value(caller[x - 8])
            p = subst(v[1], args)
            if p[0] == "plus":
                w = ("at", p[1], None if p[2] is None or v[2] is None else p[2] + v[2])
            else:
                w = ("at", p, v[2])
        else:
            break
        steps.append((n + 1, w))
        v, n = w, n + 1
    return v, n, steps


def key(v):
    return repr(v)


def report(crash, frames, at_fault):
    name = lambda n: f"{frames[n]['f']:x}" + (f" (ID {frames[n]['id']})" if frames[n]["id"] else "")
    # every live value the log shows, under the term it has in the outermost frame it lifts to
    known = {}
    for n, fr in enumerate(frames):
        terms = [(fr["vals"][r], s) for r, s in fr["live"].items() if r in fr["vals"]]
        if fr["rsp"] is not None:
            terms += [(v, live(*crash.stack[fr["rsp"] + o])) for o, v in fr["vals"].items()
                      if isinstance(o, int) and fr["rsp"] + o in crash.stack]
        for v, s in terms:
            w, m, _ = lift(parse_value(v), frames, n)
            known.setdefault((m, key(w)), s)

    acc = f"; it tried to {crash.access[0]} {crash.access[1]}" if crash.access else ""
    out = [f"{crash.exception} at {crash.module}+{crash.offset:X}: {crash.insn}{acc}"]
    regs = operand_regs(crash.insn) if at_fault else []
    if not at_fault:
        out.append(f"The fault is outside {GAME}; below is what the nearest game code, {name(0)}, passed at its call "
                   f"{frames[0]['site']:x}.")
        regs = [r for r in ARGS if r in frames[0]["vals"]]
    for r in regs:
        if r not in frames[0]["vals"]:
            continue
        v = parse_value(frames[0]["vals"][r])
        shown = crash.regs.get(r) if at_fault else None
        w, m, steps = lift(v, frames, 0)
        out.append(f"\n{r}" + (f" = {live(*shown)}" if shown else ""))
        out.append("  " + (path(w, name(m), lambda sub: known.get((m, key(sub)))) or value_words(w, "function " + name(m))))
        if steps:
            hops = [f"{name(0)}"] + [f"{name(n)} at {frames[n]['site']:x}" for n, _ in steps]
            out.append("  through: " + " <- ".join(hops))
    out.append("\n'a -> [+o]' is the pointer read at offset o of a; '[+?]' an offset the kernel does not know.")
    # what the kernel could not vouch for
    lined = sum(1 for fr in frames if fr["rsp"] is not None)
    out.append(f"Frames: {len(frames)} game function(s) from the first game frame, {lined} lined up with the log's stack.")
    for n, fr in enumerate(frames):
        if fr["depth"] is None:
            out.append(f"  {name(n)}: every path to {fr['site']:x} passes an instruction the kernel refuses; the chain stops there.")
        elif fr["verdict"][0] == "refused":
            out.append(f"  {name(n)} has no fact ({fr['verdict'][1][:100]}); its values cover only the paths the kernel follows.")
    loose = sorted({g for fr in frames for g in re.findall(r"what image ([0-9a-f]+) does", fr["verdict"][1])})
    if loose:
        out.append(f"  {len(loose)} called function(s) have no fact yet ({', '.join(loose[:5])}{' ...' if len(loose) > 5 else ''}); "
                   "taken to follow the calling convention and keep only what they are passed.")
    out.append("The statements rest on the kernel's premises (kernel/RULES.md); live values are the log's.")
    return out


def path(v, fname, live_of):
    """A pointer value as a path from its root, with the live value the log shows at each step -> text or None."""
    if v[0] != "at":
        return None
    chain, p = [], v[1]
    while p[0] == "load" and p[1] != ("image", 0):
        chain.append(p)
        p = p[1]
    if p[0] == "load":  # the value stored in a global
        root = f"[global {p[2]:x}]" if p[2] is not None else "[a global]"
    elif p[0] == "arg":
        root = f"argument {p[1]} of {fname}"
    elif p[0] in ("ret", "out", "tls", "image", "anyimage"):
        root = words(p, fname)
    else:
        return None
    seen = live_of(("at", p, 0))
    text = root + (f" = {seen}" if seen else "")
    for q in reversed(chain):
        seen = live_of(("at", q, 0))
        text += f" -> [{hexo(q[2])}]" + (f" = {seen}" if seen else "")
    if v[2] != 0:
        text += f", then {hexo(v[2])}" if v[2] is not None else ", then an unknown offset"
    return text


def main():
    a = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    a.add_argument("log")
    a.add_argument("--exe", default=os.environ.get("CRASHEXPLAIN_EXE"))
    o = a.parse_args()
    if not o.exe:
        sys.exit("give --exe or set CRASHEXPLAIN_EXE to the unpacked SkyrimSE.exe 1.6.1170")
    crash = Crash(open(o.log, encoding="utf-8", errors="replace").read())
    lines = explain(crash, o.exe)
    print("\n".join(lines))


if __name__ == "__main__":
    main()
