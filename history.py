"""A player's crash logs read together: which crashes repeat, and what changed in the mod list when one began or stopped.

    python -I history.py <folder of crash logs | log files...>

Each log is one crash. Crashes at the same place (module and offset) are one kind. For each kind: how often and
when, the plugins and SKSE DLLs that appeared in the crash just before its first one, and those that went away
after its last one when later crashes are of other kinds. A change next to a kind's start is a lead, not proof: the
logs show only crashes, not the sessions in between.
"""
import os
import re
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # -I leaves the script's folder off the path
from leancrashhelper import Crash, section  # noqa: E402


def when(path, text):
    m = re.search(r"^CRASH TIME: (\S+ \S+)", text, re.M)
    if m:
        return m[1]
    m = re.search(r"crash-(\d{4}-\d\d-\d\d)-(\d\d)-(\d\d)-(\d\d)", os.path.basename(path))
    return f"{m[1]} {m[2]}:{m[3]}:{m[4]}" if m else os.path.basename(path)


def mods(text):
    """The plugin files and the SKSE DLLs the log lists; a list the log lacks (a cut-off log) is None."""
    plugins = re.findall(r"^\t\[[ 0-9A-F:]+\]\s+(\S.*?)\s*$", section(text, "PLUGINS"), re.M)
    dlls = re.findall(r"^\t(\S.*?\.dll)\b", section(text, "SKSE PLUGINS"), re.M | re.I)
    return set(plugins) or None, set(dlls) or None


def read(paths):
    logs = []
    for p in paths:
        text = open(p, encoding="utf-8", errors="replace").read()
        c = Crash(text)
        if c.exception is None:
            continue
        site = f"{c.module}+{c.offset:X}" if c.module else f"{c.offset:#x}"
        logs.append({"time": when(p, text), "site": site, "what": f"{c.exception} at {site}: {c.insn}", "mods": mods(text)})
    return sorted(logs, key=lambda x: x["time"])


def changes(before, after):
    """What was added and removed, from the lists both logs have."""
    added, gone = [], []
    for b, a in zip(before, after):
        if b is not None and a is not None:
            added += sorted(a - b)
            gone += sorted(b - a)
    return added, gone


def names(xs, cap=8):
    return ", ".join(xs[:cap]) + (f" and {len(xs) - cap} more" if len(xs) > cap else "")


def report(logs, site=None):
    """Every place, or only the one given."""
    if not logs:
        return ["No crash logs with an exception line."]
    kinds = defaultdict(list)
    for i, x in enumerate(logs):
        kinds[x["site"]].append(i)
    out = [f"{len(logs)} crashes from {logs[0]['time']} to {logs[-1]['time']}, {len(kinds)} different places."]
    for idx in [kinds[site]] if site in kinds else sorted(kinds.values(), key=len, reverse=True):
        first, last = idx[0], idx[-1]
        out.append(f"\n{len(idx)} x {logs[first]['what']}")
        out.append(f"  first {logs[first]['time']}, last {logs[last]['time']}")
        if first > 0:
            added, gone = changes(logs[first - 1]["mods"], logs[first]["mods"])
            if added or gone:
                out.append("  changed just before its first crash: " + "; ".join(
                    s for s in ("added " + names(added) if added else "", "removed " + names(gone) if gone else "") if s))
            else:
                out.append("  no plugin or SKSE DLL changed just before its first crash")
        if last < len(logs) - 1:
            added, gone = changes(logs[last]["mods"], logs[last + 1]["mods"])
            if added or gone:
                out.append("  it stopped after: " + "; ".join(
                    s for s in ("removed " + names(gone) if gone else "", "added " + names(added) if added else "") if s))
    return out


def main(argv):
    paths = []
    for a in argv:
        paths += [os.path.join(a, f) for f in os.listdir(a) if f.lower().endswith(".log")] if os.path.isdir(a) else [a]
    if not paths:
        sys.exit(__doc__)
    print("\n".join(report(read(paths))))


if __name__ == "__main__":
    main(sys.argv[1:])
