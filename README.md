# CrashExplain

Reads a Crash Logger log of Skyrim SE 1.5.97, 1.6.640, 1.6.1170, 1.6.1179 (GOG) or 1.7.104, or of Skyrim VR 1.4.15,
and says what went wrong and where the bad value came from, read from the game's code by the EffectMap kernel: for
the faulting instruction (or, when the fault is in another DLL, what the nearest game code passed), the path from its
root through every pointer read, frame by frame up the call stack, named by the game's own classes and fields.

```
EXCEPTION_ACCESS_VIOLATION at SkyrimSE.exe+4C3914: call [rax+0x380]; it tried to read 0xFFFFFFFFFFFFFFFF
A TESObjectREFR (a placed object, a reference in a cell) in the NavMeshObstacleManager's pendingRefs list is broken:
where its function table belongs there is not a valid address. [...]
```

The console prints the fault and the verdict; the HTML page holds the full path.

Version 0.8.0.

## Use

```
python -I crashexplain.py <crash log> --exe <unpacked game executable> [--html <page.html> [--data <Skyrim>\Data]]
```

`--html` also writes the explanation for a person as one page, in the game's and a modder's terms: a one-line verdict
(what the game expected and what it found), the game system the crash is in, each step of where the bad value came
from named by the game's own classes and fields ("the list pendingRefs of the NavMeshObstacleManager: a list of placed
objects"), the log's values described ("two decimal numbers, not an address"), the SKSE plugins on the call stack, the
records and plugin files Crash Logger found nearby, which plugin's version of each record on the crash path the game
used (the last in Crash Logger's "Modified by" chain), and how sure the steps are.

`--data` reads the player's Data folder (read only): for each mesh on the crash path, whether a loose file or which
archive supplies it.

When the instruction the log shows at a fault in the game is not the game's own instruction there, the game's code was
changed in memory (in practice by an SKSE plugin, often one built for another game version); the tool says so instead
of reading the file's code, which does not apply. Under
MO2, point it at the folder the game sees; the tool does not name the mod folder a file came from.

The names need two tables in `cache/`, neither shipped here:

- `<version>/game-names.tsv.gz`: class fields, which class a global holds and function names, built for 1.6.1170 from
  CommonLibSSE-NG (GPL-3.0) as extracted by EffectMap: `python -I gamenames.py <EffectMap>/out/commonlib <unpacked
  SkyrimSE.exe 1.6.1170> <CommonLibSSE-NG include folder>` (the include folder gives the per-runtime accessors), then carried to each other version with `python -I gamenames.py carry <version> <map.tsv>`
  (the map from a function and data matcher; for SE and VR it also brings the AE-keyed community names over).
  Without it the page still renders, with offsets instead of field names.
- `skyrimae.rename`: the Address Library Database's community function names (no stated licence), downloaded on the
  first `--html` run.

`--exe` may be given once per version, or left out when `CRASHEXPLAIN_EXE` lists the executables (separated by `;` on
Windows); the one whose timestamp and size match the log's version is used. A Steam executable must be the unpacked one
(it is encrypted on disk; Steamless unpacks it); the GOG one is read as it is. The first log of a version checks that
whole game once (a few minutes) and keeps every fact in `cache/<version>/`; each log after that takes about a second.

Build the kernel first: `cd kernel` and `cargo build --release`.

### A player's crashes together

```
python -I history.py <folder of crash logs | log files...>
```

Groups the crashes by place (module and offset), most frequent first, and for each place names the plugins and SKSE
DLLs that changed in the crash just before its first one, and those that went away after its last one. Needs neither
the kernel nor the game. A change next to a crash's start or end is a lead, not proof: the logs show only crashes,
not the sessions in between. A log without a plugin list (cut off) is left out of that list's comparison.

## How it works

The kernel (`kernel/`, from EffectMap) works out, for every instruction of a function, what each register and stack
slot holds in terms of the function's own inputs: `the pointer at +0x28 of argument rcx`, `the value in global
31a7530`. This tool asks it for that at the faulting instruction and at each call of the call stack, then replaces each
argument by what the caller passed, frame by frame, until the root is a global, a call's result or an argument of a
frame it cannot pass. The stack pointer of each frame is found from the depth the kernel reports and checked against
the return address in the log's stack, so the log's stack values and saved registers are put beside the matching steps.

## CrashExplainHooks, the SKSE plugin

`plugin/` is an SKSE plugin on CommonLibSSE-NG, one DLL for SE, AE and VR (it reads no game address). At a crash it
decodes every game function on the call stack (Zydis 4.1.0, MIT, `plugin/extern/zydis`) and writes
`CrashExplain-hooks.txt` beside Crash Logger's log: each jmp or call in them that leads out of the game, the module it
reaches (through a trampoline if there is one) and its length. Vanilla code leaves the game only through its import
table, so each such line is another DLL's hook. When the report is for the same fault as the log, the page lists the
hooks, and a crash in changed game code names the DLL whose hook covers it. The handler only writes the file and lets
Crash Logger run as before.

The plugin is set up like [OpenPapyrus](https://github.com/Nightfallstorm/OpenPapyrus): it builds
[CommonLibSSE-NG](https://github.com/alandtse/CommonLibVR/tree/ng) (the `ng` branch, with its submodules) from source and
takes its packages from [vcpkg](https://github.com/microsoft/vcpkg). Copy `plugin/local-env-TEMPLATE.cmake` to
`plugin/local-env.cmake` and fill in both paths, then from an *x64 Native Tools Command Prompt* in `plugin/`:

```
cmake --preset build-relwithdebinfo-windows-msvc-flatrim
cmake --build --preset relwithdebinfo-windows-msvc-flatrim
```

`cmake --list-presets` shows the others (VR, debug, clang-cl). Every build writes `build/CrashExplain Hooks X.Y.Z.zip`
(`SKSE/Plugins/CrashExplainHooks.dll` and `.pdb`; the VR build `CrashExplain Hooks VR X.Y.Z`). `HookTest.exe` in the
build folder stands in for the game: it hooks two of its own functions the way plugins do, crashes inside them and
checks the report names both and where they lead. After adding or removing a source file, run `python ProjectGen.py`.

## The kernel copy

`kernel/` is EffectMap's `rust/` at commit 19345f2 (branch `work/rules`), with three additions that change no rule:
the fact types derive serde; `effectkernel all ... save=<file>` writes every fact as the kernel holds it; and
`effectkernel at <exe> <saved facts> show=... at=... [loose]` answers for a few functions with the saved facts for their
callees. `loose` takes a direct call of a function with no fact as a call of a function not known here (the kernel's
existing rule for a called pointer), so the walk goes on past it; the report lists those functions. Checked: the
kernel's 458 cases pass, a whole-game run gives 158,162 facts, and 500 functions checked again from the
saved file give the same text.

`data/axioms-1170.tsv` is EffectMap's axioms file at the same commit; `data/functions-1.6.1170.txt` is its list of
function starts.

## Known limits

- CrashExplainHooks sees only hooks that branch out of the game, in game functions on the call stack; changed bytes
  of another kind, vtable swaps and hooks elsewhere are not listed. An exception that some code handles over and over
  rewrites the report (once per address per two seconds), so a handled exception right before the crash can replace it.
- Only the six versions above; a log of another is refused, and so is one whose unpacked executable is not given.
- 1.6.1170 is the reference. The other versions' function starts are their own `.pdata` functions (less the chained
  pieces of split functions) plus 1.6.1170's carried by Address Library ID; their axioms and names are 1.6.1170's
  carried the same way (SE and VR through a matcher's AE-to-SE table). SE and VR have about a third fewer starts, so a
  frame there more often has no state. About 5,000 of 11,000 named addresses have no counterpart and show by rva.
- Field and base offsets are CommonLibSSE-NG's: the members and bases it places per runtime (220 accessors) move to
  each version's offset; a moved member CommonLib does not declare that way keeps 1.6.1170's offset.
- Crash Logger SSE's log layouts (tested with v1-15, v1-24 and v1-25).
- Integers are not traced: a bad index or count is named as an integer, not followed to where it was computed.
- A frame whose every path to the call passes an instruction the kernel refuses has no values; the chain stops there.
- Values in a function without a fact cover only the paths the kernel follows.
- A global is named only when EffectMap's memory dump saw it hold an object; others show by rva.
- Field names cover the classes CommonLibSSE-NG lays out; a field it does not name shows by offset. Both name sources
  are community reverse engineering and can be wrong.
- The verdict line covers a few patterns (null, two floats, an invalid address read as a function table, a negative
  index, a call to 0); other crashes get the steps without a verdict.
- `--data` reads only archives of version 104 and 105 with stored names; a mesh's source ignores the order the game loads archives in when several hold it (it lists them all).
- A crash with no game code on the call stack at all is refused, also when it is inside an SKSE plugin (17 of 426
  logs, mostly drivers and system DLLs).
- The plugin scan misses plugins that find their patch site by a byte pattern, and plugins built for another game
  version (they hold that version's ID or address); a match means a plugin may patch there, not that it does.
- A call stack is followed only through probable game frames in an unbroken run from the first one.

Every statement rests on the kernel's premises (`kernel/RULES.md`).
