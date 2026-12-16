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
        self.assertEqual(x.stack[0xA8][0], 0x7FF600000440)

    def test_no_exception_line_is_refused(self):
        x = c.Crash(LOG.replace("Unhandled exception", "Handled"))
        self.assertTrue(c.explain(x, ["unused"])[0].startswith("Not explained"))

    def test_other_version_is_refused(self):
        x = c.Crash(LOG.replace("v1.6.1170", "v1.6.1179"))
        self.assertTrue(c.explain(x, ["unused"])[0].startswith("Not explained"))

    def test_wrong_executable_is_refused(self):
        x = c.Crash(LOG)
        self.assertIn("none of the executables", c.explain(x, [__file__])[0])

    def test_hooks_report_beside_the_log(self):
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "crash-1.log")
            put(log, LOG.encode())
            report_ = ("CrashExplain Hooks 0.1.0\nexception C0000005 at SkyrimSE.exe+7AF954\n"
                       "hook SkyrimSE.exe+7AF950 5 jmp Some Plugin.dll+1A20 through 7FF64D2B0000\nhook SkyrimSE.exe+7AF440 6 call Other.dll+10\n")
            put(os.path.join(d, "CrashExplain-hooks.txt"), report_.encode())
            x = c.Crash(LOG)
            self.assertEqual(c.hooks_beside(log, x), [("SkyrimSE.exe", 0x7AF950, 5, "jmp", "Some Plugin.dll"),
                                                     ("SkyrimSE.exe", 0x7AF440, 6, "call", "Other.dll")])
            put(os.path.join(d, "CrashExplain-hooks.txt"), report_.replace("7AF954", "1234").encode())
            self.assertEqual(c.hooks_beside(log, x), [])  # a report of another crash

    def test_module_name_with_spaces(self):
        x = c.Crash(LOG.replace("SkyrimSE.exe+07AF954", "Papyrus Stack Stalker.dll+0045767", 1))
        self.assertEqual((x.module, x.offset), ("Papyrus Stack Stalker.dll", 0x45767))

    def test_vr_log_names_its_game_module(self):
        self.assertEqual(c.Crash(LOG.replace("Skyrim SSE v1.6.1170", "Skyrim VR v1.4.15")).game, "SkyrimVR.exe")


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
    def test_mesh_in_archive_and_loose(self):
        with tempfile.TemporaryDirectory() as d:
            put(os.path.join(d, "A.bsa"), bsa({"meshes\\landscape\\rocks": ["rockcliff01.nif"]}))
            self.assertEqual(plugins.mesh_source(d, "Landscape\\Rocks\\RockCliff01.nif"), (False, ["A.bsa"]))
            os.makedirs(os.path.join(d, "meshes", "Landscape", "Rocks"))
            put(os.path.join(d, "meshes", "Landscape", "Rocks", "RockCliff01.nif"), b"")
            self.assertEqual(plugins.mesh_source(d, "Landscape\\Rocks\\RockCliff01.nif"), (True, ["A.bsa"]))

    def test_log_parts(self):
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


class PapyrusCall(unittest.TestCase):
    def test_names_native_script_and_plugin(self):
        import report, types
        text = ("PLUGINS:\n\t[ 0]     Skyrim.esm\n\t[4D]     Mod.esp\n\t[FE:  2]     Light.esp\n\nSTACK:\n"
                '[alias A on quest Q (FE002801)].s.OnUpdate() - "Light_Script.psc" Line 0\n'
                '[alias B on quest R (4D59F0D3)].t.OnUpdate() - "Other.psc" Line 3\n')
        s = report.papyrus_call(types.SimpleNamespace(text=text),
                                ["Character (unnamed function)", "Actor::IsHostileToActor", "function 9f82a0",
                                 "BSScript::NF_util::NativeFunctionBase::Call"])
        self.assertIn("Actor::IsHostileToActor", s)
        self.assertIn("Light_Script.psc", s)
        self.assertIn("Light.esp", s)
        self.assertEqual(report.papyrus_call(types.SimpleNamespace(text=text), ["Actor::Update"]), "")

if __name__ == "__main__":
    unittest.main()
