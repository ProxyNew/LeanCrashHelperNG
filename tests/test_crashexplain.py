"""The log parser and the path rendering, without the kernel or the game: python -I tests/test_crashexplain.py"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import crashexplain as c  # noqa: E402
import gamenames  # noqa: E402
import history
import report  # noqa: E402
import plugins  # noqa: E402
import struct  # noqa: E402
import tempfile  # noqa: E402

LOG = """Skyrim SSE v1.6.1170
CrashLoggerSSE v1-25-0-0

Unhandled exception "EXCEPTION_ACCESS_VIOLATION" at 0x7FF600000954 SkyrimSE.exe+07AF954\tmov rcx, [rcx+rbp*8]
Access Violation: Tried to read memory at 0x0193A601BC40

CALL STACK ([P]robable / [S]tack scan):
\t[ 0][P] 0x7FF600000954   SkyrimSE.exe+07AF954 -> 42710+0x124\tmov rcx, [rcx+rbp*8]
\t[ 1][P] 0x7FF600000440   SkyrimSE.exe+07AF440 -> 42703+0x30\tinc ebx
\t[ 2][P] 0x7FFB8346DDA7   KERNEL32.DLL+002DDA7

REGISTERS:
\tRCX 0x18BA6202500      (void*)
\tRDX 0x18BA77FD8C0      (ActorKnowledge*)
\t\tName: "Soldier"
\t\tFormID: 0xFF000F64

STACK:
\t[RSP+0  ] 0x18BA601BC40      (void*)
\t[RSP+A8 ] 0x7FF600000440     (void* -> SkyrimSE.exe+07AF440\tinc ebx)
"""


class Parse(unittest.TestCase):
    def test_log(self):
        x = c.Crash(LOG)
        self.assertEqual((x.version, x.module, x.offset), ("1.6.1170", "SkyrimSE.exe", 0x7AF954))
        self.assertEqual(x.access, ("read", "0x0193A601BC40"))
        self.assertEqual(x.frames[:2], [(0, True, "SkyrimSE.exe", 0x7AF954, "42710"), (1, True, "SkyrimSE.exe", 0x7AF440, "42703")])
        self.assertEqual(x.base, 0x7FF600000954 - 0x7AF954)
        self.assertEqual(c.live(*x.regs["rdx"]), '0x18ba77fd8c0 ActorKnowledge* [Name: "Soldier", FormID: 0xFF000F64]')
        self.assertEqual(x.stack[0xA8][0], 0x7FF600000440)

    def test_no_exception_line_is_refused(self):
        x = c.Crash(LOG.replace("Unhandled exception", "Handled"))
        self.assertTrue(c.explain(x, "unused")[0].startswith("Not explained"))

    def test_other_version_is_refused(self):
        x = c.Crash(LOG.replace("v1.6.1170", "v1.5.97"))
        self.assertTrue(c.explain(x, "unused")[0].startswith("Not explained"))


class Values(unittest.TestCase):
    def test_path(self):
        v = c.parse_value("[[[image 31a7530]+?]+0x28]+0x0")
        self.assertEqual(c.chain(v, lambda s: None), (("load", ("image", 0), 0x31a7530), [(None, None), (0x28, None)], 0, None))

    def test_looks(self):
        self.assertIn("decimal point (1 and 1)", report.looks(0x3F8000003F800000))
        self.assertIn("not a valid address", report.looks(0x1000000900019))
        self.assertIn("null", report.looks(0))
        self.assertIn("-249112", report.number(0xFFFC32E8))

    def test_container_types(self):
        self.assertEqual(gamenames.array_elem("BSTArray<NiPointer<DetectionListener>>"), "NiPointer<DetectionListener>")
        self.assertEqual(gamenames.pointee("NiPointer<DetectionListener>"), "DetectionListener")
        self.assertEqual(gamenames.pointee("TESObjectREFR *"), "TESObjectREFR")

    def test_relevant_records(self):
        text = 'POSSIBLE RELEVANT OBJECTS:\n\tRSP+1E0: (PlayerCharacter*) "Prisoner" [0x00000014] ("Skyrim.esm")\n\tRBP: (TES*)\n\nX:\n'
        self.assertEqual(report.relevant_records(text), [("PlayerCharacter", "Prisoner", "0x00000014", "Skyrim.esm")])

    def test_argument_replaced_by_what_the_caller_passed(self):
        v = c.parse_value("[arg(rcx)+0x28]+0x0")
        frames = [{"vals": {}, "depth": 8}, {"vals": {"rcx": "[[image 31a7530]+?]+0x0"}, "depth": 0x38}]
        w, n, steps = c.lift(v, frames, 0)
        self.assertEqual((w, n, len(steps)), (c.parse_value("[[[image 31a7530]+?]+0x28]+0x0"), 1, 1))

    def test_offset_argument_moves_the_load(self):
        p = c.subst(c.parse_value("[arg(rcx)+0x28]+0x0")[1], {"rcx": c.parse_value("[image 31a7530]+0x10")})
        self.assertEqual(p, ("load", ("load", ("image", 0), 0x31a7530), 0x38))



def tes4(form, flags, masters, records=()):
    body = b"".join(b"MAST" + struct.pack("<H", len(m) + 1) + m.encode() + b"\0" + b"DATA\x08\0" + bytes(8) for m in masters)
    out = b"TES4" + struct.pack("<IIIHHHH", len(body), flags, 0, 0, 0, form, 0) + body
    for fid in records:
        out += b"STAT" + struct.pack("<IIIHHHH", 0, 0, fid, 0, 0, 44, 0)
    return out


def bsa(files):
    """A minimal version-105 archive holding files {folder: [names]}."""
    folders = list(files)
    names = b"".join(n.encode() + b"\0" for f in folders for n in files[f])
    nfiles = sum(len(v) for v in files.values())
    head = b"BSA\0" + struct.pack("<IIIIIII", 105, 36, 3, len(folders), nfiles, 0, len(names)) + struct.pack("<I", 0)
    recs = b"".join(struct.pack("<QIIQ", 0, len(files[f]), 0, 0) for f in folders)
    blocks = b"".join(bytes([len(f) + 1]) + f.encode() + b"\0" + bytes(16 * len(files[f])) for f in folders)
    return head + recs + blocks + names


def put(path, data):
    with open(path, "wb") as f:
        f.write(data)


class PluginTests(unittest.TestCase):
    def test_header_and_findings(self):
        with tempfile.TemporaryDirectory() as d:
            put(os.path.join(d, "Old.esp"), tes4(43, 0, ["Skyrim.esm"]))
            put(os.path.join(d, "Light.esp"), tes4(44, 0x200, ["Skyrim.esm"], [0x01000801, 0x01001000, 0x00012345]))
            self.assertEqual(plugins.header(os.path.join(d, "Old.esp")), (43, False, ["Skyrim.esm"]))
            found = plugins.plugin_findings(d, ["Skyrim.esm", "Old.esp", "Light.esp"])
            self.assertEqual(len(found), 2)
            self.assertIn("form version 43", found[0])
            self.assertIn("adds 1 record(s)", found[1])

    def test_mesh_in_archive_and_loose(self):
        with tempfile.TemporaryDirectory() as d:
            put(os.path.join(d, "A.bsa"), bsa({"meshes\\landscape\\rocks": ["rockcliff01.nif"]}))
            self.assertEqual(plugins.mesh_source(d, "Landscape\\Rocks\\RockCliff01.nif"), (False, ["A.bsa"]))
            os.makedirs(os.path.join(d, "meshes", "Landscape", "Rocks"))
            put(os.path.join(d, "meshes", "Landscape", "Rocks", "RockCliff01.nif"), b"")
            self.assertEqual(plugins.mesh_source(d, "Landscape\\Rocks\\RockCliff01.nif"), (True, ["A.bsa"]))

    def test_plugins_referring(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "SKSE", "Plugins"))
            put(os.path.join(d, "SKSE", "Plugins", "Hooker.dll"), b"MZ" + struct.pack("<II", 36547, 0x640FCF))
            put(os.path.join(d, "SKSE", "Plugins", "Other.dll"), b"MZ" + struct.pack("<I", 12345))
            text = "SKSE PLUGINS:\n\tHooker.dll v1\n\tOther.dll\n\tMissing.dll\n\nPLUGINS:\n"
            self.assertEqual(plugins.skse_plugins(text), ["Hooker.dll", "Other.dll", "Missing.dll"])
            got = plugins.plugins_referring(d, plugins.skse_plugins(text), {"id": 36547, "site": 0x640FCF, "fn": 0x640120})
            self.assertEqual(got, [("Hooker.dll", ["id", "site"])])

    def test_log_parts(self):
        self.assertEqual(plugins.load_order("PLUGINS:\n\tLight: 1\tRegular: 1\n\t[ 0]     Skyrim.esm\n\t[FE:  0] A.esl\n"),
                         ["Skyrim.esm", "A.esl"])
        raw = (0, "", ['File: "Skyrim.esm"', "Modified by: Skyrim.esm -> Update.esm -> Rocks.esp"])
        self.assertEqual(report.record_plugins(raw), ("Skyrim.esm", "Rocks.esp", ["Skyrim.esm", "Update.esm", "Rocks.esp"]))

    def test_history(self):
        def log(when, site, plugins, dlls):
            return (f"CRASH TIME: {when}\nSkyrim SSE v1.6.1170\n\nUnhandled exception \"EXCEPTION_ACCESS_VIOLATION\" at 0x1 {site}\tnop\n\n"
                    + ("SKSE PLUGINS:\n" + "".join(f"\t{d}\n" for d in dlls) + "\n" if dlls else "")
                    + ("PLUGINS:\n" + "".join(f"\t[{i:2}]     {p}\n" for i, p in enumerate(plugins)) + "\n" if plugins else ""))
        with tempfile.TemporaryDirectory() as d:
            for name, text in (("a", log("2024-01-01 10:00:00", "A.dll+10", ["Skyrim.esm"], ["A.dll", "B.dll"])),
                               ("b", log("2024-01-01 11:00:00", "A.dll+10", None, ["A.dll", "B.dll"])),
                               ("c", log("2024-01-01 12:00:00", "SkyrimSE.exe+20", ["Skyrim.esm", "X.esp"], ["B.dll"]))):
                put(os.path.join(d, name + ".log"), text.encode())
            out = "\n".join(history.report(history.read([os.path.join(d, n + ".log") for n in "abc"])))
        self.assertIn("2 x EXCEPTION_ACCESS_VIOLATION at A.dll+10", out)
        self.assertIn("it stopped after: removed A.dll", out)  # b has no plugin list: no false "added X.esp"
        self.assertNotIn("X.esp", out.split("1 x")[0])

if __name__ == "__main__":
    unittest.main()
