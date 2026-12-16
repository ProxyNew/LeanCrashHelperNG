"""The log parser and the path rendering, without the kernel or the game: python -I tests/test_crashexplain.py"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import crashexplain as c  # noqa: E402
import gamenames  # noqa: E402
import report  # noqa: E402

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


if __name__ == "__main__":
    unittest.main()
