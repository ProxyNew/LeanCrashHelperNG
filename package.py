"""Build the player's downloads: python -I package.py <folder with Python's unpacked embeddable zip> <the plugin's zip>

build/LEANCrashHelper X.Y.Z.zip, a mod: the plugin, and the reader it starts (the tool, Python and the data of every
version in cache/). build/LEANCrashHelper Manual X.Y.Z.zip: the same reader without the plugin, started with
LEANCrashHelper.bat to pick a log by hand. The Address Library Database's function names state no licence, so they stay
out, also of the tables they were carried into.
"""
import os
import re
import shutil
import subprocess
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import leancrashhelper as c  # noqa: E402
CODE = ["leancrashhelper.py", "gameindex.py", "gamenames.py", "history.py", "narrate.py", "player.py", "plugins.py", "report.py", "snapshot.py"]

# what of Python the reader uses; of Python's library (python312.zip) it gets the modules its own code loads, as plain files
PYTHON = ["LICENSE.txt", "pythonw.exe", "python312.dll", "vcruntime140.dll", "_ctypes.pyd", "libffi-8.dll", "_lzma.pyd"]


def rows(version):
    with open(c.cache(version, "game-names.tsv"), encoding="utf-8") as f:
        return f.readlines()


def main():
    version = re.search(r"^Version (\d+\.\d+\.\d+)\.", open(os.path.join(HERE, "README.md"), encoding="utf-8").read(), re.M)[1]
    out = os.path.join(HERE, "build", f"LEANCrashHelper {version}")
    shutil.rmtree(out, ignore_errors=True)
    shutil.unpack_archive(sys.argv[2], out)
    home = os.path.join(out, "SKSE", "Plugins", "LEANCrashHelper")
    app = os.path.join(home, "app")
    os.remove(os.path.join(out, "SKSE", "Plugins", "LEANCrashHelper.pdb"))
    os.makedirs(os.path.join(home, "python"))
    for name in PYTHON:
        shutil.copy(os.path.join(sys.argv[1], name), os.path.join(home, "python"))
    ask = f"import sys; sys.path.insert(0, {HERE!r}); import encodings.cp1252, traceback, " + ", ".join(n[:-3] for n in CODE)
    ask += "; print(*[m.__spec__.origin for m in list(sys.modules.values()) if getattr(m, '__spec__', None)], sep='\\n')"
    used = subprocess.run([os.path.join(sys.argv[1], "python.exe"), "-I", "-B", "-X", "utf8", "-c", ask], capture_output=True, text=True, check=True).stdout
    with zipfile.ZipFile(os.path.join(sys.argv[1], "python312.zip")) as z:
        z.extractall(os.path.join(home, "python", "lib"), {x.split("python312.zip")[1][1:].replace("\\", "/") for x in used.splitlines() if "python312.zip" in x})
    with open(os.path.join(home, "python", "python312._pth"), "w") as f:
        f.write("lib\n.\n")
    os.makedirs(os.path.join(app, "data"))
    for name in CODE:
        shutil.copy(os.path.join(HERE, name), app)
    shutil.copy(os.path.join(HERE, "LICENSE"), home)
    ours = {r.split("\t")[2] for r in rows(c.VERSIONS[0]) if r.startswith("N\t")}  # the names CommonLib gives
    for v in c.VERSIONS:
        os.makedirs(os.path.join(app, "cache", v))
        shutil.copy(c.cache(v, "index.bin"), os.path.join(app, "cache", v))
        shutil.copy(c.datafile(v, "functions"), os.path.join(app, "data"))
        with open(os.path.join(app, "cache", v, "game-names.tsv"), "w", encoding="utf-8") as f:
            f.writelines(r for r in rows(v) if not r.startswith("N\t") or r.split("\t")[2] in ours)
    print(shutil.make_archive(out, "zip", out))
    manual = os.path.join(HERE, "build", f"LEANCrashHelper Manual {version}")
    shutil.rmtree(manual, ignore_errors=True)
    shutil.move(home, os.path.join(manual, "LEANCrashHelper"))
    with open(os.path.join(manual, "LEANCrashHelper", "LEANCrashHelper.bat"), "w", newline="\r\n") as f:
        f.write('@start "" "%~dp0python\\pythonw.exe" -I -B -X utf8 "%~dp0app\\player.py" %1\n')
    print(shutil.make_archive(manual, "zip", manual))
    shutil.rmtree(out)
    shutil.rmtree(manual)


if __name__ == "__main__":
    main()
