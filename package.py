"""Build the player's download: python -I package.py <folder with Python's unpacked embeddable zip> <the plugin's zip>

build/LEANCrashHelper X.Y.Z.zip, a mod: the plugin, and in SKSE/Plugins/LEANCrashHelper the tool it starts, Python, the
data of every version in cache/ and LEANCrashHelper.bat for explaining an older log by hand. The
Address Library Database's function names state no licence, so they stay out, also of the tables they were carried into.
"""
import gzip
import os
import re
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import leancrashhelper as c  # noqa: E402
CODE = ["leancrashhelper.py", "gameindex.py", "gamenames.py", "history.py", "narrate.py", "player.py", "plugins.py", "report.py", "snapshot.py"]


def rows(version):
    with gzip.open(c.cache(version, "game-names.tsv.gz"), "rt", encoding="utf-8") as f:
        return f.readlines()


def main():
    version = re.search(r"^Version (\d+\.\d+\.\d+)\.", open(os.path.join(HERE, "README.md"), encoding="utf-8").read(), re.M)[1]
    out = os.path.join(HERE, "build", f"LEANCrashHelper {version}")
    shutil.rmtree(out, ignore_errors=True)
    shutil.unpack_archive(sys.argv[2], out)
    home = os.path.join(out, "SKSE", "Plugins", "LEANCrashHelper")
    app = os.path.join(home, "app")
    shutil.copytree(sys.argv[1], os.path.join(home, "python"))
    os.makedirs(os.path.join(app, "data"))
    for name in CODE:
        shutil.copy(os.path.join(HERE, name), app)
    shutil.copy(os.path.join(HERE, "LICENSE"), home)
    ours = {r.split("\t")[2] for r in rows(c.VERSIONS[0]) if r.startswith("N\t")}  # the names CommonLib gives
    for v in c.VERSIONS:
        os.makedirs(os.path.join(app, "cache", v))
        shutil.copy(c.cache(v, "index.bin"), os.path.join(app, "cache", v))
        shutil.copy(c.datafile(v, "functions"), os.path.join(app, "data"))
        with gzip.open(os.path.join(app, "cache", v, "game-names.tsv.gz"), "wt", encoding="utf-8") as f:
            f.writelines(r for r in rows(v) if not r.startswith("N\t") or r.split("\t")[2] in ours)
    with open(os.path.join(home, "LEANCrashHelper.bat"), "w", newline="\r\n") as f:
        f.write('@echo off\ntitle LEANCrashHelper\n"%~dp0python\\python.exe" -I -X utf8 "%~dp0app\\player.py" %1\necho.\npause\n')
    print(shutil.make_archive(out, "zip", out))


if __name__ == "__main__":
    main()
