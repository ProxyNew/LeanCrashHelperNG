"""What explains a player's crash, in two ways. With --watch <process id> <folder of the logs> the plugin started it with
the game: it waits for the game to end and opens the page when there is a new crash log. Without, the player started it
(LEANCrashHelper.bat) and picks the log in a file window, or dropped it on the .bat."""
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


def documents():
    """The Documents folder, wherever Windows keeps it (OneDrive moves it)."""
    folder, at = uuid.UUID("FDD39AD0-238F-46AF-ADB4-6C85480369C7").bytes_le, ctypes.c_wchar_p()
    ctypes.windll.shell32.SHGetKnownFolderPath(folder, 0, None, ctypes.byref(at))
    return at.value or os.path.expanduser("~/Documents")


def newest(folders):
    """The newest crash log in the folders or one level below them, or None."""
    found = [p for f in folders for sub in ("", "*") for p in glob.glob(os.path.join(glob.escape(f), sub, "crash-*.log"))]
    return max(found, key=os.path.getmtime, default=None)


class OpenFileName(ctypes.Structure):  # OPENFILENAMEW
    _fields_ = [(n, t) for names, t in (
        ("size", ctypes.c_uint32), ("owner instance", ctypes.c_void_p), ("filter custom", ctypes.c_wchar_p), ("maxcustom index", ctypes.c_uint32),
        ("file", ctypes.c_void_p), ("maxfile", ctypes.c_uint32), ("filetitle", ctypes.c_wchar_p), ("maxtitle", ctypes.c_uint32),
        ("folder title", ctypes.c_wchar_p), ("flags", ctypes.c_uint32), ("offsets", ctypes.c_uint32), ("ext", ctypes.c_wchar_p),
        ("data hook", ctypes.c_void_p), ("template", ctypes.c_wchar_p), ("reserved", ctypes.c_void_p), ("more", ctypes.c_uint32 * 2)) for n in names.split()]


def pick():
    """The log the player picks, or None. The window opens where the newest crash log is."""
    newest_log = newest(glob.glob(os.path.join(glob.escape(documents()), "My Games", "Skyrim*", "SKSE")))
    path = ctypes.create_unicode_buffer(32768)
    ask = OpenFileName(size=ctypes.sizeof(OpenFileName), file=ctypes.addressof(path), maxfile=len(path), title="Choose a crash log",
                       filter="Crash logs (*.log, *.txt)\0*.log;*.txt\0All files\0*.*\0", index=1,
                       folder=os.path.dirname(newest_log) if newest_log else documents(), flags=0x81804)  # an existing file, no read-only box
    return path.value if ctypes.windll.comdlg32.GetOpenFileNameW(ctypes.byref(ask)) else None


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


def explain(log):
    """Write the page beside the log and open it -> what to tell the player when there is none."""
    page = os.path.splitext(log)[0] + ".html"
    said = leancrashhelper.explain_file(log, page)
    if not os.path.exists(page):
        return said[-1]
    logs = history.read(glob.glob(os.path.join(glob.escape(os.path.dirname(log)), "crash-*.log")))
    this = next((x["site"] for x in history.read([log])), None)
    if len(logs) > 1 and any(x["site"] == this for x in logs):
        with open(page, "a", encoding="utf-8") as f:
            f.write("<h2>This crash among your other crash logs</h2><p>A change listed here is a lead, not proof.</p>"
                    f"<pre style=\"white-space:pre-wrap\">{html.escape(chr(10).join(history.report(logs, this)))}</pre>")
    os.startfile(page)
    return None


def main():
    if sys.argv[1:2] == ["--watch"]:
        log = watch(int(sys.argv[2]), sys.argv[3])
        if log:
            explain(log)
        return
    log = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else pick()
    if not log:
        return
    try:
        said = explain(log)
    except Exception as error:  # there is no console to show it in
        said = f"This file could not be explained ({type(error).__name__}: {error})."
    if said:
        ctypes.windll.user32.MessageBoxW(None, f"{said}\n\n{log}", "LEANCrashHelper", 0x30)


if __name__ == "__main__":
    main()
