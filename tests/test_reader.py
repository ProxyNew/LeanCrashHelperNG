"""The crash log reader on made-up logs: python -I tests/test_reader.py <folder with Explain.exe>"""
import lzma
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import package  # noqa: E402

EXPLAIN = os.path.join(sys.argv.pop(1), "Explain.exe")
LOG = """Skyrim SSE v1.6.1170
CrashLoggerSSE v1-25-0-0

Unhandled exception "EXCEPTION_ACCESS_VIOLATION" at 0x7FF600001003 SkyrimSE.exe+0001003\tmov rax, [rcx+0x14]
Access Violation: Tried to read memory at 0x00000000005A

CALL STACK ([P]robable / [S]tack scan):
\t[ 0][P] 0x7FF600001003   SkyrimSE.exe+0001003 -> 10+0x3\tmov rax, [rcx+0x14]
\t[ 1][P] 0x7FF600002005   SkyrimSE.exe+0002005 -> 20+0x5\tinc ebx

REGISTERS:
\tRCX 0x46               (size_t) [70]
\tRDI 0x18BA77FD8C0      (Script*)
\t\tFormID: 0xFF000F64
\t\tFormType: Script (19)

STACK:
\t[RSP+0  ] 0x7FF600002005     (void* -> SkyrimSE.exe+0002005\tinc ebx)

"""
INDEX = "F 1000\n3 mov\n4 mov\n1 ret\n= GIVEN 1\n@1003 0\nrcx [arg(rcx)+0x8]+0x0\nF 2000\n5 call 0x140001000\n1 ret\n= GIVEN 1\n@2000 8\nrcx [image 5000]+0x0\n"


def data_file(folder):
    block = lzma.compress(INDEX.encode())
    table = lzma.compress(f"image 1000 3000\nblock 1000 0 {len(block)}".encode())
    names = "G\t5000\tTES\nF\tTES\t8\t8\tcells\tTESObjectCELL *\tptr\tTESObjectCELL\n"
    path = os.path.join(folder, "1.6.1170.data")
    package.container(path, [("1.6.1170/i", block + table + len(table).to_bytes(4, "little")),
                             ("1.6.1170/n", lzma.compress(names.encode())), ("1.6.1170/f", lzma.compress(b"1000\n2000"))])
    return folder


class Reader(unittest.TestCase):
    def explain(self, log, data=False, page=False):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "crash-1.log")
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(log)
            args = [EXPLAIN, data_file(d) if data else os.path.join(d, "none"), path] + ([os.path.join(d, "p.html")] if page else [])
            out = subprocess.run(args, capture_output=True, text=True, encoding="utf-8").stdout
            if page:
                with open(os.path.join(d, "p.html"), encoding="utf-8") as f:
                    return f.read()
            return out

    def test_the_kernels_answer_is_joined_over_the_call(self):
        out = self.explain(LOG, data=True)
        self.assertIn("rcx = [arg(rcx)+0x8]+0x0", out)
        self.assertIn("rcx = [image 5000]+0x0", out)
        self.assertIn("cell", out.split("kernel's direct answer")[0])

    def test_without_data_the_log_alone_is_explained(self):
        out = self.explain(LOG)
        self.assertIn("the small number 70", out)
        self.assertIn("What to do: 1.", out)

    def test_the_file_for_another_game_version(self):
        out = self.explain(LOG.replace("v1.6.1170", "v1.6.640"), data=True)
        self.assertIn("the data file for Skyrim 1.6.640 is not installed (found: 1.6.1170)", out)
        self.assertIn("What to do: 1.", out)

    def test_a_paste_without_tabs_reads_the_same(self):
        self.assertEqual(self.explain(LOG.replace("\t", "    ")), self.explain(LOG))
        self.assertIn("the small number 70", self.explain("\n".join(x.lstrip("\t") for x in LOG.split("\n"))))

    def test_a_call_through_an_object_is_not_called_deleted(self):
        out = self.explain(LOG.replace("mov rax, [rcx+0x14]", "call [rdi+0x10]").replace("0x00000000005A", "0xFFFFFFFFFFFFFFFF"))
        self.assertIn("another kind than it expects", out)
        self.assertNotIn("deleted", out)

    def test_every_exception_and_place_gives_steps(self):
        for exception in ("EXCEPTION_ACCESS_VIOLATION", "EXCEPTION_INT_DIVIDE_BY_ZERO", "EXCEPTION_STACK_OVERFLOW", "EXCEPTION_BREAKPOINT", "0xC0000999"):
            for module in ("SkyrimSE.exe", "My Mod.dll", "nvwgf2umx.dll", "ntdll.dll"):
                log = LOG.replace("EXCEPTION_ACCESS_VIOLATION", exception).replace("SkyrimSE.exe+0001003", module + "+0001003")
                self.assertIn("What to do: 1.", self.explain(log), (exception, module))

    def test_a_record_told_on_one_line(self):
        out = self.explain(LOG.replace("(Script*)\n\t\tFormID: 0xFF000F64", '(TESQuest*) "Home" [0x0B02D268] ("My Mod.esp")\n\t\tFlags: 0x00000009'))
        self.assertIn("0x0B02D268, in My Mod.esp", out)

    def test_other_crash_handlers_are_not_the_caller(self):
        frames = "".join(f"\t[ {i}][P] 0x7FFC00001000   {m}+0001000\n" for i, m in enumerate(
            ("CrashLogger.dll", "Handler.dll", "KERNELBASE.dll", "ntdll.dll", "ntdll.dll", "Guilty.dll", "KERNEL32.DLL", "ntdll.dll")))
        start, end = LOG.index("\t[ 0][P]"), LOG.index("\nREGISTERS")
        out = self.explain(LOG[:start] + frames + LOG[end:])
        self.assertNotIn("Handler.dll", out)
        self.assertIn("Guilty.dll", out)

    def test_a_file_that_is_no_crash_log_is_refused(self):
        self.assertTrue(self.explain("hello\n").startswith("Not explained"))

    def test_the_page_escapes_the_logs_text(self):
        page = self.explain(LOG.replace("(Script*)", '(char*) "<script>x.nif"'), page=True)
        self.assertNotIn("<script>x", page)
        page = self.explain(LOG.replace("0xFF000F64", "0xFF000F64<img src=x>").replace("[rcx+0x14]", "[rdi+0x14]"), page=True)
        self.assertNotIn("<img", page)


if __name__ == "__main__":
    unittest.main()
