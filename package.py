"""Build the player's downloads: python -I package.py <the plugin's build folder>

build/LeanCrashHelperNG X.Y.Z.zip, a mod: the plugin, its settings, and the reader it starts (the program, the licences).
build/Data for Skyrim <game version>.zip: what is known of that version's code, installed with it. Made from cache/<game version>/,
which is not in the repository: index.bin (plugin/reader/Data.cpp describes it), functions.txt and game-names.tsv (gamenames.py).
build/LeanCrashHelperNG Manual X.Y.Z.zip: the reader alone, with every version's data.
--data writes only build/data/<game version>.data, the reader's data files (plugin/reader/Data.cpp reads them). The Address Library
Database's function names state no licence, so they stay out of it, also where they were carried into a table.
"""
import glob
import lzma
import os
import re
import shutil
import struct
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
BUILD = os.path.join(HERE, "build")
DATA = os.path.join(BUILD, "data")
VERSIONS = {"1.6.1170": "1.6.1170", "1.6.1179": "1.6.1179 (GOG)", "1.6.640": "1.6.640", "1.7.104": "1.7.104", "1.5.97": "1.5.97", "1.4.15": "VR 1.4.15"}  # the first has only CommonLib's names


def read(*path):
    with open(os.path.join(HERE, *path), "rb") as f:
        return f.read()


def container(path, pieces):
    """A data file from (name, bytes) pairs."""
    at = 16 + 32 * len(pieces)
    with open(path, "wb") as f:
        f.write(b"LCHDATA1" + struct.pack("<Q", len(pieces)))
        for name, data in pieces:
            f.write(struct.pack("<16sQQ", name.encode(), at, len(data)))
            at += len(data)
        for _, data in pieces:
            f.write(data)


def write_data():
    ours = None
    shutil.rmtree(DATA, ignore_errors=True)
    os.makedirs(DATA)
    for v in VERSIONS:
        rows = read("cache", v, "game-names.tsv").decode().splitlines()
        ours = ours or {r.split("\t")[2] for r in rows if r.startswith("N\t")}
        names = "\n".join(r for r in rows if not r.startswith("N\t") or r.split("\t")[2] in ours)
        starts = "\n".join(x.split()[0] for x in read("cache", v, "functions.txt").decode().splitlines() if x.strip())
        container(os.path.join(DATA, v + ".data"), [(f"{v}/i", read("cache", v, "index.bin")), (f"{v}/n", lzma.compress(names.encode())), (f"{v}/f", lzma.compress(starts.encode()))])


def main():
    write_data()
    if sys.argv[1:] == ["--data"]:
        return
    made = sys.argv[1]
    version = re.search(r"^set\(VERSION (\S+)\)", read("plugin", "CMakeLists.txt").decode(), re.M)[1]
    mod, manual = os.path.join(BUILD, f"LeanCrashHelperNG {version}"), os.path.join(BUILD, f"LeanCrashHelperNG Manual {version}")
    for folder in (mod, manual):
        shutil.rmtree(folder, ignore_errors=True)
    plugins = os.path.join(mod, "SKSE", "Plugins")
    os.makedirs(plugins)
    shutil.copy(os.path.join(made, "LeanCrashHelperNG.dll"), plugins)
    shutil.copy(os.path.join(HERE, "plugin", "LeanCrashHelperNG.ini"), plugins)
    reader = os.path.join(manual, "LeanCrashHelperNG")
    os.makedirs(reader)
    shutil.copy(os.path.join(made, "LeanCrashHelperNG.exe"), reader)
    shutil.copytree(DATA, reader, dirs_exist_ok=True)
    with open(os.path.join(reader, "LICENSE.txt"), "wb") as f:  # ours, then those of the libraries built in
        f.write(read("LICENSE"))
        notices = [(os.path.basename(os.path.dirname(n)), read(n)) for n in sorted(glob.glob(os.path.join(glob.escape(made), "vcpkg_installed", "*", "share", "*", "copyright")))]
        lib = re.search(r'CLIB_PATH "([^"]+)"', read("plugin", "local-env.cmake").decode())[1]
        notices += [("CommonLibSSE-NG (GPL-3.0, the licence above), https://github.com/alandtse/CommonLibVR", read(lib, "EXCEPTIONS.md") + b"\n" + read(lib, "licenses", "LICENSE-MIT.txt")),
                    ("Zydis", read("plugin", "extern", "zydis", "Zydis.h").split(b"*/")[0])]
        for name, text in notices:
            if name not in ("vcpkg-cmake", "vcpkg-cmake-config"):  # only used to build
                f.write(f"\n\n{'-' * 40} {name}\n\n".encode() + text)
    print(shutil.make_archive(manual, "zip", manual))
    shutil.move(reader, plugins)
    for old in glob.glob(os.path.join(glob.escape(plugins), "LeanCrashHelperNG", "*.data")):
        os.remove(old)
    print(shutil.make_archive(mod, "zip", mod))
    shutil.rmtree(mod)
    for v, name in VERSIONS.items():
        path = os.path.join(BUILD, f"Data for Skyrim {name}.zip")
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
            z.write(os.path.join(DATA, v + ".data"), f"SKSE/Plugins/LeanCrashHelperNG/{v}.data")
        print(path)
    shutil.rmtree(manual)


if __name__ == "__main__":
    main()
