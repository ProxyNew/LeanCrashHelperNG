"""The player's archives and loose files, read only: where a mesh comes from.

Used by report.py when --data names the game's Data folder. Under a mod manager's virtual folder (MO2) the files are
read from wherever --data points; the tool does not resolve which mod folder a file came from.
"""
import os
import struct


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
        version, folder_off, flags, nfolders, _, _, names_len = struct.unpack_from("<IIIIIII", head, 4)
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
