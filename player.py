"""What explains a player's crash. The plugin starts it with the game (--watch <process id> <folder of the logs>): it waits
for the game to end and opens the page when there is a new crash log. LEANCrashHelper.bat starts it by hand: it explains the newest crash log, or the one dropped on it,
and opens the page. It asks for the folder of the logs only when there is none in the usual places, and remembers it."""
import ctypes
import glob
import html
import os
import sys
import time
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import history  # noqa: E402
import leancrashhelper  # noqa: E402
SAVED = os.path.join(HERE, "..", "log-folder.txt")


def documents():
    """The Documents folder, wherever Windows keeps it (OneDrive moves it)."""
    folder, at = uuid.UUID("FDD39AD0-238F-46AF-ADB4-6C85480369C7").bytes_le, ctypes.c_wchar_p()
    ctypes.windll.shell32.SHGetKnownFolderPath(folder, 0, None, ctypes.byref(at))
    return at.value or os.path.expanduser("~/Documents")


def newest(folders):
    """The newest crash log in the folders or one level below them, or None."""
    found = [p for f in folders for sub in ("", "*") for p in glob.glob(os.path.join(glob.escape(f), sub, "crash-*.log"))]
    return max(found, key=os.path.getmtime, default=None)


def find_log():
    saved = open(SAVED, encoding="utf-8").read().strip() if os.path.exists(SAVED) else None
    usual = glob.glob(os.path.join(glob.escape(documents()), "My Games", "Skyrim*", "SKSE"))
    log = newest(([saved] if saved else []) + usual)
    while log is None:
        print("No crash log found in the usual places. Drag the folder with Crash Logger's logs into this window and press Enter.")
        folder = input("> ").strip().strip('"')
        if not folder:
            sys.exit("No folder given.")
        log = newest([folder])
        if log:
            with open(SAVED, "w", encoding="utf-8") as f:
                f.write(folder)
    return log


def watch(pid, folder):
    """Wait for the game to end -> the crash log it left, or None."""
    start, k = time.time(), ctypes.windll.kernel32
    k.OpenProcess.restype, k.WaitForSingleObject.argtypes = ctypes.c_void_p, (ctypes.c_void_p, ctypes.c_uint32)
    game = k.OpenProcess(0x100000, False, pid)  # SYNCHRONIZE
    if not game:
        return None
    k.WaitForSingleObject(game, 0xFFFFFFFF)
    log = newest([os.path.normpath(folder)])
    return log if log and os.path.getmtime(log) >= start else None


def main():
    if sys.argv[1:2] == ["--watch"]:
        log = watch(int(sys.argv[2]), sys.argv[3])
        if not log:
            return
    else:
        log = sys.argv[1] if len(sys.argv) > 1 else find_log()
    page = os.path.splitext(log)[0] + ".html"
    print(f"Reading {log}\n")
    print("\n".join(leancrashhelper.explain_file(log, page)))
    if os.path.exists(page):
        logs = history.read(glob.glob(os.path.join(glob.escape(os.path.dirname(log)), "crash-*.log")))
        this = next((x["site"] for x in history.read([log])), None)
        if len(logs) > 1 and any(x["site"] == this for x in logs):
            with open(page, "a", encoding="utf-8") as f:
                f.write("<h2>This crash among your other crash logs</h2><p>A change listed here is a lead, not proof.</p>"
                        f"<pre style=\"white-space:pre-wrap\">{html.escape(chr(10).join(history.report(logs, this)))}</pre>")
        print(f"\nThe whole explanation: {page}")
        os.startfile(page)


if __name__ == "__main__":
    main()
