"""The log parser and the path rendering, without the kernel or the game: python -I tests/test_leancrashhelper.py"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import leancrashhelper as c  # noqa: E402
import gamenames  # noqa: E402
import history
import narrate  # noqa: E402
import random  # noqa: E402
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
        self.assertTrue(c.explain(x)[0].startswith("Not explained"))

    def test_a_version_without_its_index_is_told(self):
        with mock.patch.object(c, "cache", lambda *_: "nowhere"):
            self.assertTrue(c.explain(c.Crash(LOG))[-1].startswith("No answer: the data for Skyrim 1.6.1170 is not installed"))

    @unittest.skipUnless(os.name == "nt", "the player's starter is for Windows")
    def test_player_finds_the_newest_log_and_remembers_a_folder(self):
        import player
        with tempfile.TemporaryDirectory() as d:
            usual, other = os.path.join(d, "My Games", "Skyrim Special Edition", "SKSE"), os.path.join(d, "my [logs]")
            for folder in (usual, os.path.join(other, "Crashlogs")):
                os.makedirs(folder)
            saved, log = os.path.join(d, "log-folder.txt"), os.path.join(other, "Crashlogs", "crash-2.log")
            open(log, "w").close()
            with mock.patch.multiple(player, documents=lambda: d, SAVED=saved), mock.patch("builtins.print"):
                with mock.patch("builtins.input", side_effect=["C:\\nowhere", f'"{other}"']):
                    self.assertEqual(player.find_log(), log)  # asked until a folder has logs
                self.assertEqual(player.find_log(), log)  # remembered
                new = os.path.join(usual, "crash-1.log")
                open(new, "w").close()
                os.utime(new, (2e9, 2e9))
                self.assertEqual(player.find_log(), new)

    def test_trainwreck_log(self):
        x = c.Crash("SkyrimSE v1.6.1170\ntrainwreck v1.4.0\n\nUnhandled exception \"EXCEPTION_ACCESS_VIOLATION\" at 0x7FF800028867 My Mod.dll+0028867 A::B\n\n"
                    "PROBABLE CALL STACK:\n    [0 ] 0x7FF800028867 My Mod.dll+0028867 A::B\n        [C:\\src\\A.cpp:12]\n        cmp byte ptr [rsi+1Ah],4Eh\n"
                    "    [1 ] 0x7FF765A50DBD     SkyrimSE.exe+0CD0DBD\n        nop\n\nREGISTERS:\n    RSI 0x0                (size_t)\n\n"
                    "MODULES:\n    My Mod.dll\n        Address: 0x7FF800000000\n\nSCRIPT EXTENDER PLUGINS:\n    My Mod.dll      v1.2.3\n")
        self.assertEqual((x.version, x.module, x.offset, x.insn), ("1.6.1170", "My Mod.dll", 0x28867, "cmp byte ptr [rsi+0x1A], 0x4E"))
        self.assertEqual([f[2:4] for f in x.frames], [("My Mod.dll", 0x28867), ("SkyrimSE.exe", 0xCD0DBD)])
        self.assertEqual((x.regs["rsi"][0], narrate.source(x, 0), narrate.version_of(x, "My Mod.dll")), (0, "A.cpp:12", " 1.2.3"))
        self.assertIn("nothing there (null)", narrate.fault(x, [], [], None))

    def test_the_loggers_own_frames_are_not_the_caller(self):
        x = c.Crash("Skyrim SSE v1.6.1170\n\nUnhandled exception \"EXCEPTION_ACCESS_VIOLATION\" at 0x000000000000\n\nPROBABLE CALL STACK:\n"
                    "\t[0] 0x7FF925EB9B1F CrashLogger.dll+0099B1F\tnop\n\t[1] 0x7FF9B1196B6C KERNELBASE.dll+0156B6C\n\t[2] 0x7FF9B3A3861D ntdll.dll+00A861D\n\n"
                    "STACK:\n\t[RSP+0  ] 0x7FF7EBE145A8     (void* -> SkyrimSE.exe+11845A8\ttest al, al)\n")
        self.assertEqual((x.frames, x.base), ([(0, True, "SkyrimSE.exe", 0x11845A8, None)], 0x7FF7EAC90000))

    def test_a_division_is_not_a_bad_address(self):
        x = c.Crash(LOG.replace("EXCEPTION_ACCESS_VIOLATION", "EXCEPTION_INT_DIVIDE_BY_ZERO").replace("mov rcx, [rcx+rbp*8]", "div [rcx+0xA0]"))
        self.assertEqual(narrate.fault(x, [], [], None), "The game divided a number by zero.")

    def test_the_kernels_own_words(self):
        x = c.Crash(LOG)
        frames = [{"vals": {"rcx": "[arg(rdx)+0x8]+0x0"}, "site": 0x7AF954, "verdict": ("GIVEN", False)},
                  {"vals": {"rcx": "K(1)", "rdx": "[image 2fc1b78]+0x0"}, "site": 0x7AF43B, "verdict": ("refused", False)}]
        self.assertEqual(c.direct(x, frames, [{"reg": "rcx", "role": "address", "hops": [1], "raw": (0, "")}]),
                         ["at SkyrimSE.exe+7AF954: rcx = [arg(rdx)+0x8]+0x0   (checked)   the log: 0x0",
                          "  called from SkyrimSE.exe+7AF43B: rdx = [image 2fc1b78]+0x0   (not fully checked)"])

    def test_index(self):
        import lzma
        import gameindex
        block = "F 1000\n3 mov\n5 call 0x140002000\n1 ret\n= GIVEN 1\n@1000 8\nrcx arg(rcx)+0x0\n+10 entry rbx\n@1003 28\n-+10\nrdx Sp(0)\nF 2000\n5 jmp 0x140003000\n= refused 0\n"
        data = lzma.compress(block.encode())
        table = lzma.compress(f"image 1000 3000\nclass 5000 16 Thing\nblock 1000 0 {len(data)}".encode())
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "index.bin")
            with open(path, "wb") as f:
                f.write(data + table + len(table).to_bytes(4, "little"))
            x = gameindex.Index(path)
            got = x.states([0x1000, 0x2000], [0x1000, 0x1003])
            self.assertEqual(got[0], {0x1000: (8, {"rcx": "arg(rcx)+0x0", 0x10: "entry rbx"}), 0x1003: (0x28, {"rcx": "arg(rcx)+0x0", "rdx": "Sp(0)"})})
            self.assertEqual(got[1], {0x1000: ("GIVEN", True), 0x2000: ("refused", False)})
            self.assertEqual((x.last_insn(0x1000, 0x1008), x.last_insn(0x1000, 0x1004)), ((0x1003, "call 0x140002000"),) * 2)
            self.assertEqual((x.in_code(0x2FFF), x.in_code(0x3000), x.classes), (True, False, {0x5000: ("Thing", 16)}))
            x.file.close()

    def test_hooks_report_beside_the_log(self):
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "crash-1.log")
            put(log, LOG.encode())
            report_ = ("LEANCrashHelper 0.1.0\nexception C0000005 at SkyrimSE.exe+7AF954\n"
                       "hook SkyrimSE.exe+7AF950 5 jmp Some Plugin.dll+1A20 through 7FF64D2B0000\nhook SkyrimSE.exe+7AF440 6 call Other.dll+10\n")
            put(os.path.join(d, "LEANCrashHelper-hooks.txt"), report_.encode())
            x = c.Crash(LOG)
            self.assertEqual(c.hooks_beside(log, x), [("SkyrimSE.exe", 0x7AF950, 5, "jmp", "Some Plugin.dll"),
                                                     ("SkyrimSE.exe", 0x7AF440, 6, "call", "Other.dll")])
            put(os.path.join(d, "LEANCrashHelper-hooks.txt"), report_.replace("7AF954", "1234").encode())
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


def crash_of(text=LOG, **fields):
    x = c.Crash(text)
    for k, v in fields.items():
        setattr(x, k, v)
    return x


class NoNames:
    globals, poly = {0x10: "TES"}, {"TESObjectREFR"}

    def field(self, cls, off):
        return {("TES", 8): ("cells", "BSTArray<TESObjectCELL *>", "value", "")}.get((cls, off))

    def function(self, rva, fid):
        return None


class Parts(unittest.TestCase):
    def test_a_pointer_to_an_inner_part_gets_the_parts_class(self):
        import gamenames
        names = gamenames.Names("1.6.1170")
        raws = {"rax": (0x1000, "(PlayerCharacter*)", []), "rbx": (0x10A0, "(PlayerCharacter*)", []), "rcx": (0x5000, "(PlayerCharacter*)", [])}
        self.assertEqual([r[1] for r in names.relabel(raws, raws.values()).values()], ["(PlayerCharacter*)", "(MagicTarget*) in PlayerCharacter", "(PlayerCharacter*)"])


class Memory(unittest.TestCase):
    """A snapshot in the format of plugin/src/Snapshot.cpp: an object at 0x10000 whose +0x18 points to one at 0x20000."""
    def setUp(self):
        import struct
        import snapshot
        block = lambda **at: b"".join(at.get(f"x{o:x}", 0).to_bytes(8, "little") for o in range(0, 256, 8))
        blocks = {0x10000: block(x18=0x20000, x20=0x30000), 0x20000: block(x8=5)}
        section = lambda tag, value, body: struct.pack("<4sIQ", tag, len(body), value) + body
        regs = dict.fromkeys(snapshot.REGS, 0) | {"rbx": 0x10000}
        pack = lambda r: struct.pack("<17Q", *r.values())
        self.data = (b"CXSNAP1\0" + section(b"EXCP", 0x140001000, struct.pack("<6Q16x", 0xC0000005, 0, 0, 0x140000000, 0x1000000, 1) + pack(regs))
                     + section(b"THRD", 7, pack(regs | {"rsi": 0x10000}) + bytes(64))
                     + section(b"MAPS", 0, struct.pack("<QQII", 0x10000, 0x21000, 4, 0) + struct.pack("<QQII", 0x30000, 0x31000, 0, 0))
                     + section(b"BLKS", 2, struct.pack("<2Q", *blocks) + b"".join(blocks.values())))
        self.m = snapshot.Snapshot(self.data)

    def test_terms_get_the_values_memory_held(self):
        known = lambda p: (0x10000, "", []) if p == ("arg", "rcx") else None
        inner = ("load", ("arg", "rcx"), 0x18)
        self.assertEqual(self.m.address(inner, known), 0x20000)
        self.assertEqual(self.m.address(("load", inner, 8), known), 5)
        self.assertIsNone(self.m.address(("load", ("arg", "rdx"), 8), known))  # not known, so not guessed
        self.assertEqual(self.m.settle(("or", [("load", inner, 8), inner]), 0x20000, known), inner)
        self.assertEqual(self.m.settle(("load", ("arg", "rcx"), None), 0x30000, known), ("load", ("arg", "rcx"), 0x20))

    def test_states_threads_and_a_file_cut_short(self):
        import snapshot
        self.assertEqual([self.m.state(a) for a in (0x10000, 0x30000, 0x50000)], ["data", "reserved", "free"])
        self.assertEqual(self.m.sharing(0x10018, 0x10000), 1)
        self.assertFalse(snapshot.Snapshot(self.data[:-9]).blocks)

    def test_a_placed_object_is_not_its_base_record(self):
        import narrate
        r = narrate.record((1, "(TESObjectREFR*)", ["\t\tObject Reference: ", '\t\tFile: "A.esp"', '\t\tName: "Book"', "\t\tFormID: 0x000ED604", "\t\tFormType: Book (27)",
                                                    '\t\tFile: "B.esm"', "\t\tFormID: 0x06000A92", "\t\tFormType: Reference (61)"]))
        self.assertEqual((r["id"], r["chain"], r["name"], r["base"]), ("0x06000A92", ["B.esm"], "Book", ("0x000ED604", ["A.esp"])))

    def test_values_stop_at_a_broken_link(self):
        frames = [{"depth": 8, "vals": {}}, {"depth": 8, "vals": {"rcx": "arg(rdx)+0x0"}}]
        v = ("at", ("arg", "rcx"), 0)
        self.assertEqual(c.lift(v, frames, 0)[1], 1)
        frames[0]["cut"] = True
        self.assertEqual(c.lift(v, frames, 0), (v, 0, []))

    def test_a_hook_breaks_the_link(self):
        crash, caller = c.Crash(""), {"insn": "call 0x140002000", "site": 0x1010}
        self.assertFalse(c.broken(crash, "", [0x1000, 0x2000], 0x2000, caller))
        crash.hooks = [(crash.game, 0x2000, 5, "jmp", "Mod.dll")]
        self.assertTrue(c.broken(crash, "", [0x1000, 0x2000], 0x2000, caller))

    def test_file_names(self):
        import narrate
        self.assertEqual(narrate.files([(0x10000001, r'(char*) "meshes\armor\[elle]maid\dress shiny.tri"', []), (0x10000001, r'(char*) "\4.hkx"', [])]),
                         [r"meshes\armor\[elle]maid\dress shiny.tri"])

    def test_another_object_in_the_place_is_told_and_not_suspected(self):
        import gamenames
        import narrate
        names, crash = gamenames.Names("1.6.1170"), c.Crash("")
        crash.memory = self.m
        process = ("load", ("arg", "rcx"), 0xF8)
        live = {("arg", "rcx"): (0x1000, "(Character*)", ["FormID: 0x0001A67D"]), process: (0x2000, "(TESObjectREFR*)", ["FormID: 0x0002FF3F"])}.get
        it = {"reg": "rdx", "role": "address", "raw": (5, "", []), "now": None, "w": ("at", ("load", process, 0x50), 0), "live": live,
              "path": (("arg", "rcx"), [(0xF8, live(process))], 0, live(("arg", "rcx")))}
        self.assertIn("now holds a placed object", narrate.reused(it, crash, names)[0])
        self.assertEqual([s.name for s in narrate.suspects(crash, [], [it], names)], ["0x0001A67D"])
        live = {("arg", "rcx"): live(("arg", "rcx")), process: (0x2000, "(void*)", [])}.get
        self.assertIsNone(narrate.reused(it | {"live": live}, crash, names))

    def test_a_place_that_changed_since_is_told(self):
        import narrate
        crash = c.Crash("")
        crash.memory = self.m
        it = {"raw": (0x99, "", []), "now": 0x20000, "w": ("at", ("load", ("arg", "rcx"), 0x18), 0), "live": lambda p: (0x10000, "", [])}
        text = narrate.since(it, crash)
        self.assertIn("something changed it", text)
        self.assertIn("1 other thread had", text)


class Narrate(unittest.TestCase):
    """No crash type falls through: every value, kernel term and stop gives words and steps."""

    def test_every_value_has_a_kind(self):
        r = random.Random(1)
        for v in [0, 1, 0xFFFF, 0x10000, (1 << 64) - 1, 1 << 63, 0x3F800000] + [r.getrandbits(r.choice((8, 20, 32, 47, 64))) for _ in range(5000)]:
            self.assertTrue(all(narrate.kind(v, crash_of())))
        self.assertEqual(narrate.kind(0x656D6167, crash_of())[1], "a piece of text ('game')")

    def test_every_kernel_place_is_read_and_said(self):
        """The forms are those of place() in kernel/src/term.rs."""
        r = random.Random(2)
        off = lambda: r.choice(("+?", "+0x0", "+0x8", "-0x10"))

        def place(d):
            if d == 0 or r.random() < .2:
                return r.choice(("arg(rcx)", "arg(stk+28)", "image", "image 5a0", "[image ?]", "[image 10]", "thread-local", "ret(1a)", "out(1a,+0x8)"))
            return r.choice((lambda: f"[{place(d - 1)}{off()}]", lambda: f"reach({place(d - 1)})", lambda: f"({place(d - 1)} or {place(d - 1)})"))()
        for _ in range(3000):
            text = place(4) + off()
            v = c.parse_value(text)
            self.assertEqual(v[0], "at", text)
            words, _, shape = narrate.say(v[1], lambda p: None, NoNames(), lambda p: None)
            self.assertIn(shape, ("object", "list"))
            self.assertTrue(words is None or "None" not in words, (text, words))
        self.assertEqual(narrate.say(c.parse_value("[[[image 10]+0x8]+?]+0x0")[1], lambda p: None, NoNames(), None)[:2],
                         ("an entry of the cells list of a TES object", "TESObjectCELL"))

    def test_every_stop_gives_a_verdict_and_steps(self):
        for exc in list(narrate.EXCEPTIONS) + ["EXCEPTION_ACCESS_VIOLATION", "EXCEPTION_SINGLE_STEP", "0xC0000999"]:
            for module in ("SkyrimSE.exe", "Mod.dll", "nvwgf2umx.dll", "ntdll.dll", "tbbmalloc.dll", None):
                for insn in ("mov rcx, [rcx+rbp*8]", "call rax", "", "int3", "nop"):
                    what, _, steps = narrate.tell(crash_of(exception=exc, module=module, insn=insn), [], [], None)
                    self.assertTrue(what.endswith(".") and steps, (exc, module, insn, what))

    def test_the_mod_that_handed_over_the_value_is_named(self):
        text = LOG.replace("SkyrimSE.exe+07AF440 -> 42703+0x30\tinc ebx", "OneMod.dll+0000440\tinc ebx |  C:\\src\\A.cpp:12 void NS::Take(int) [?Take@NS@@]")
        x = crash_of(text)
        v = c.parse_value("arg(rcx)+0x0")
        it = {"reg": "rcx", "role": "address", "raw": x.regs["rcx"], "w": v, "m": 0, "hops": [], "path": None, "live": lambda p: None}
        x.operands = [("rcx", "address")]
        what, who, steps = narrate.tell(x, [it], [{"f": 1, "id": None}], NoNames())
        self.assertIn("from what OneMod.dll handed the game", what)
        self.assertEqual((who[0].strength, who[0].name), ("direct", "OneMod.dll"))
        self.assertIn("NS::Take (A.cpp:12)", who[0].why)
        self.assertIn("OneMod.dll", steps[0])

    def test_address_and_index_without_a_scale(self):
        regs = {"r14": (5, "(size_t) [5]", []), "rbp": (9, "(void*)", [])}
        self.assertEqual(c.operand_regs("mov al, [r14+rbp*1]", regs), [("r14", "index"), ("rbp", "address")])
        self.assertEqual(c.operand_regs("mov al, [r14+rbp*1]", regs, {"r14": "arg(rcx)+0x0", "rbp": "I"}), [("r14", "address"), ("rbp", "index")])


class PapyrusCall(unittest.TestCase):
    def test_names_the_running_script_and_its_plugin(self):
        text = ("PLUGINS:\n\t[ 0]     Skyrim.esm\n\t[4D]     Mod.esp\n\t[FE:  2]     Light.esp\n\nSTACK:\n"
                '\t[RSP+0  ] 0x1      (BSScript::NativeFunction3<TESFaction,void>*)\n\t\tFunction: "SetAlly"\n\t\tStack Trace:\n'
                '[alias B on quest R (4D59F0D3)].t.OnUpdate() - "Other.psc" Line 3\n\t\tStack Trace:\n'
                '[F (0001BCC0)].Faction.SetAlly() - "<native>" Line ?\n[alias A on quest Q (FE002801)].s.OnUpdate() - "Light_Script.psc" Line 0\n')
        self.assertEqual(narrate.script(crash_of(text=text), True), ("SetAlly", "Light_Script.psc", "Light.esp"))
        self.assertIsNone(narrate.script(crash_of(text=text), False))


if __name__ == "__main__":
    unittest.main()
