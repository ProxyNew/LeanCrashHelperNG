"""The player's plugins and archives, read only: where a mesh comes from, and plugin headers that are known to crash.

Used by report.py when --data names the game's Data folder. Under a mod manager's virtual folder (MO2) the files are
read from wherever --data points; the tool does not resolve which mod folder a file came from.
"""
import os
import re
import struct


def load_order(text):
    """The plugin list Crash Logger printed, in load order."""
    m = re.search(r"^PLUGINS:\s*$(.*?)(?=^\S|\Z)", text, re.M | re.S)
    return re.findall(r"^\t\[[^\]]+\]\s+(.+?)\s*$", m[1], re.M) if m else []


def header(path):
    """A plugin's TES4 header -> (form version, is ESL-flagged, masters)."""
    with open(path, "rb") as f:
        head = f.read(24)
        if head[:4] != b"TES4":
            return None
        size, flags = struct.unpack_from("<II", head, 4)
        body = f.read(size)
    masters, i = [], 0
    while i + 6 <= len(body):
        sig, n = body[i:i + 4], struct.unpack_from("<H", body, i + 4)[0]
        if sig == b"MAST":
            masters.append(body[i + 6:i + 6 + n].rstrip(b"\0").decode("cp1252"))
        i += 6 + n
    return struct.unpack_from("<H", head, 20)[0], bool(flags & 0x200), masters


def new_record_ids(path, own_index):
    """Object IDs of the records a plugin adds (not overrides), for the ESL range check."""
    with open(path, "rb") as f:
        data = f.read()
    out, i = [], struct.unpack_from("<I", data, 4)[0] + 24  # past TES4
    while i + 24 <= len(data):
        if data[i:i + 4] == b"GRUP":
            i += 24  # a group's records follow its header
            continue
        fid = struct.unpack_from("<I", data, i + 12)[0]
        if fid >> 24 == own_index:
            out.append(fid & 0xFFFFFF)
        i += 24 + struct.unpack_from("<I", data, i + 4)[0]
    return out


def plugin_findings(data, order):
    """Known plugin problems, as sentences: old-format plugins and light plugins that add records out of range."""
    out = []
    for name in order:
        path = os.path.join(data, name)
        try:
            h = header(path) if os.path.isfile(path) else None
        except OSError:
            h = None
        if not h:
            continue
        form, esl, masters = h
        if form == 43:
            out.append(f"{name} was saved in the old Skyrim (LE) format (form version 43). Such plugins are a known "
                       "cause of crashes; opening and saving it in the Special Edition Creation Kit converts it.")
        if esl or name.lower().endswith(".esl"):
            bad = [x for x in new_record_ids(path, len(masters)) if x > 0xFFF]
            if bad:
                out.append(f"{name} is a light plugin (ESL) but adds {len(bad)} record(s) with IDs above 0xFFF, outside "
                           "the range a light plugin may use; those records can overwrite others.")
    return out


def skse_plugins(text):
    """The SKSE plugin files Crash Logger listed."""
    m = re.search(r"^SKSE PLUGINS:\s*$(.*?)(?=^\S|\Z)", text, re.M | re.S)
    return re.findall(r"^\t(\S.*?\.dll)\b", m[1], re.M | re.I) if m else []


def plugins_referring(data, dlls, targets):
    """SKSE plugins whose file holds one of targets {what: 32-bit value} as a constant: plugins find the game code
    they patch by Address Library ID or by a per-version address, and both are stored in the DLL as such constants."""
    out = []
    for name in dlls:
        path = os.path.join(data, "SKSE", "Plugins", name)
        if not os.path.isfile(path):
            continue
        with open(path, "rb") as f:
            blob = f.read()
        hits = [what for what, v in targets.items() if v and struct.pack("<I", v) in blob]
        if hits:
            out.append((name, hits))
    return out


def archives_with(data, rel):
    """The .bsa archives in data that hold the file rel (a path under Data, e.g. meshes\\x.nif)."""
    want = rel.lower().replace("/", "\\")
    found = []
    for name in sorted(os.listdir(data)):
        if name.lower().endswith(".bsa"):
            try:
                if want in bsa_files(os.path.join(data, name)):
                    found.append(name)
            except (OSError, struct.error):
                pass
    return found


def bsa_files(path):
    """Every file path in a Skyrim SE archive (version 104 or 105), lower case."""
    with open(path, "rb") as f:
        head = f.read(36)
        if head[:4] != b"BSA\0":
            return set()
        version, folder_off, flags, nfolders, nfiles, _, names_len = struct.unpack_from("<IIIIIII", head, 4)
        if not flags & 1 or not flags & 2:  # folder and file names must be stored
            return set()
        rec = 24 if version == 105 else 16
        f.seek(folder_off)
        counts = [struct.unpack_from("<I", f.read(rec), 8)[0] for _ in range(nfolders)]
        folders = []
        for n in counts:
            ln = f.read(1)[0]
            folders.append(f.read(ln).rstrip(b"\0").decode("cp1252").lower())
            f.seek(16 * n, 1)
        names = f.read(names_len).split(b"\0")
    out, k = set(), 0
    for folder, n in zip(folders, counts):
        for name in names[k:k + n]:
            out.add(f"{folder}\\{name.decode('cp1252').lower()}")
        k += n
    return out


def mesh_source(data, nif):
    """Where the game takes a mesh from: the loose file wins over archives."""
    rel = nif if nif.lower().startswith("meshes") else os.path.join("meshes", nif)
    loose = os.path.isfile(os.path.join(data, rel))
    return loose, archives_with(data, rel)
