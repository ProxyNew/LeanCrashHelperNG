# LEANCrashHelper

Reads a Crash Logger log of Skyrim SE 1.5.97, 1.6.640, 1.6.1170, 1.6.1179 (GOG) or 1.7.104, or of Skyrim VR 1.4.15,
and says what went wrong, where the bad value came from, what it points to and what to do about it, read from the game's code by the EffectMap kernel: for
the faulting instruction (or, when the fault is in another DLL, what the nearest game code passed), the path from its
root through every pointer read, frame by frame up the call stack, named by the game's own classes and fields.

```
EXCEPTION_ACCESS_VIOLATION at SkyrimSE.exe+9EB37F: mov r10, [rdi]; it tried to read 0x000000000001
The game tried to use an object from what OStim.dll handed the game, but found the small number 1 instead. [...]
OStim.dll gave the game the value that failed, or passed it on, in GameAPI::GameActor::UnequipItem (GameActor.h:118).
What to do: 1. Check that OStim.dll (the log shows version 7.5.1) is its newest build and the one made for Skyrim 1.6.1170. [...]
```

The console prints the fault and the verdict; the HTML page holds the full path and every suspect.

Version 0.9.0.

## Use

A player has two downloads:

- **`LEANCrashHelper X.Y.Z.zip`, automatic.** A mod, installed beside Crash Logger. The plugin starts a hidden reader with
  the game; it waits for the game to end, and when there is a new crash log it writes the page beside the log and opens
  it in the browser. `OpenPage = no` in `LEANCrashHelper.ini` turns that off.
- **`LEANCrashHelper Manual X.Y.Z.zip`, for an older log or someone else's.** Not a mod: unpack it anywhere, start
  `LEANCrashHelper.bat` and choose the log (or drop the log on it). The page is written beside the log and opened.

`python -I package.py <folder> <plugin zip>` builds both from the folder of Python's unpacked embeddable zip
(python.org), the plugin's zip (below) and the indexes in `cache/`.

From this repository:

```
python -I leancrashhelper.py <crash log> [--html <page.html> [--data <Skyrim>\Data]]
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
- `skyrimae.rename`: the Address Library Database's community function names, from `meh321/AddressLibraryDatabase` on
  GitHub. It states no licence, so the player's package leaves these names out. Over 452 logs that took the sentence
  "It happened in ..." from 22 verdicts and a function name from one, and changed no other verdict.

What the kernel says of the game's code is worked out beforehand, once per game version, into
`cache/<version>/index.bin` (about 23 MB, no game code in it): the state at every memory access and call, where each
instruction starts, and the class of every function table. A log of a version without its index is explained from the
log alone, and the console says so. To build one (about 8 minutes, plus a few for the version's facts the first time):

```
python -I gameindex.py <version> <unpacked game executable>
```

A Steam executable must be the unpacked one (it is encrypted on disk; Steamless unpacks it); the GOG one is read as it
is. One whose timestamp and size are not the version's is refused.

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

### The verdict

`narrate.py` holds no list of known crashes. It translates each input completely and puts the answer together from the
parts, so a crash nobody has seen before gets an answer too:

- **what failed**: every exception, and every place the processor can stop at;
- **what was found**: every 64-bit value has a kind (nothing, a small number, text, decimal numbers, a damaged address ...);
- **where it came from**: every term the kernel can print, in the game's class and field names; a step nothing names is left out;
- **what it points to**: the DLL that crashed or handed the game the value, the running Papyrus script, the records, models,
  files and save that the failing code held. *Part of the crash* means it is the failing code, or supplied or holds the
  failing value; *a lead* means the failing code was only working with it or was called by it;
- **what to do**: steps by the sort of suspect. With no suspect, the part of the game it happened in and the mods that touch it.

The unit tests feed random values, every form of kernel term and every kind of stop through it. A crash that needs its
own rule is a gap in one of these translations: fix the translation, never add the crash or a mod's name.

## The SKSE plugin

`plugin/` is an SKSE plugin on CommonLibSSE-NG, one DLL for SE, AE and VR (it reads no game address). At a crash it
decodes every game function on the call stack (Zydis 4.1.0, MIT, `plugin/extern/zydis`) and writes
`LEANCrashHelper-hooks.txt` beside Crash Logger's log (a player who gave Crash Logger another folder writes the same one
in `LEANCrashHelper.ini`): each jmp or call in them that leads out of the game, the module it reaches (through a
trampoline if there is one) and its length. Vanilla code leaves the game only through its import table, so each such
line is another DLL's hook. When the report is for the same fault as the log, the page lists the hooks, and a crash in
changed game code names the DLL whose hook covers it. The handler only writes the file and lets Crash Logger run as
before.

It also saves `LEANCrashHelper-memory.bin` there, once per crash address: what the registers, the stack and the game globals
used on the call stack point to, followed outwards level by level (at most 16 MB), which addresses exist, and the other
threads' registers and innermost stack. `snapshot.py` reads it when its registers equal the log's, and the kernel's terms
then get real values: each place on the path shows what it held, several possible sources become the one that fits, an
object is named from its own function table, and the verdict says whether the bad address exists, whether the place
changed after it was read, and whether another thread held the same object. It shows the memory at the crash, not who
damaged it earlier. The file can hold text from the game such as folder and character names, and it stays on the
player's computer: LEANCrashHelper sends nothing, so whoever shares a log decides whether to add it.

The plugin is set up like [OpenPapyrus](https://github.com/Nightfallstorm/OpenPapyrus): it builds
[CommonLibSSE-NG](https://github.com/alandtse/CommonLibVR/tree/ng) (the `ng` branch, with its submodules) from source and
takes its packages from [vcpkg](https://github.com/microsoft/vcpkg). Copy `plugin/local-env-TEMPLATE.cmake` to
`plugin/local-env.cmake` and fill in both paths, then from an *x64 Native Tools Command Prompt* in `plugin/`:

```
cmake --preset build-relwithdebinfo-windows-msvc-flatrim
cmake --build --preset relwithdebinfo-windows-msvc-flatrim
```

`cmake --list-presets` shows the others (VR, debug, clang-cl). Every build writes `build/LEANCrashHelper X.Y.Z.zip`
(`SKSE/Plugins/LEANCrashHelper.dll`, `.ini` and `.pdb`; the VR build `LEANCrashHelper VR X.Y.Z`). `HookTest.exe` in the
build folder stands in for the game: it hooks two of its own functions the way plugins do, crashes inside them and
checks the report names both and where they lead. After adding or removing a source file, run `python ProjectGen.py`.

## The kernel copy

`kernel/` is EffectMap's `rust/` at commit 19345f2 (branch `work/rules`), with four additions that change no rule:
the fact types derive serde; `effectkernel all ... save=<file>` writes every fact as the kernel holds it;
`effectkernel at <exe> <saved facts> show=... at=... [loose]` answers for a few functions with the saved facts for their
callees; and `effectkernel index` does that, always `loose`, for every function and prints its instructions. `loose` takes a direct call of a function with no fact as a call of a function not known here (the kernel's
existing rule for a called pointer), so the walk goes on past it; the report lists those functions. Checked: the
kernel's 458 cases pass, a whole-game run gives 158,162 facts, and 500 functions checked again from the
saved file give the same text.

`data/axioms-1170.tsv` is EffectMap's axioms file at the same commit; `data/functions-1.6.1170.txt` is its list of
function starts.

## Known limits

- The plugin sees only hooks that branch out of the game, in game functions on the call stack; changed bytes
  of another kind, vtable swaps and hooks elsewhere are not listed. An exception that some code handles over and over
  rewrites the report (once per address per two seconds), so a handled exception right before the crash can replace it.
- Only the six versions above; a log of another is explained from the log alone.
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
- Only the game's own code is traced. The trace ends at the first DLL on the call stack, and also where the game's own
  call leads to another function than the next one on the stack, or the plugin saw a hook on that call: a DLL may
  have changed the values in between. A hook behind a call through a pointer shows only when its DLL is on the stack.
- A log often does not show who damaged the memory. The verdict then names only the part of the game and what to test first.
- A DLL that handed the game a value may only have passed it on (a hook that calls the game's own function).
- Text left over in an unused part of an active function's stack can name a file or save that has nothing to do with the crash;
  files are therefore always a lead.
- `--data` reads only archives of version 104 and 105 with stored names; a mesh's source ignores the order the game loads archives in when several hold it (it lists them all).
- With no game code on the call stack (mostly crashes inside plugins and drivers) or a game version without data, the kernel
  has nothing to trace: the verdict comes from the log alone.
- A log whose tabs or line breaks were lost when it was pasted is read only in part.
- The plugin scan misses plugins that find their patch site by a byte pattern, and plugins built for another game
  version (they hold that version's ID or address); a match means a plugin may patch there, not that it does.
- A call stack is followed only through probable game frames in an unbroken run from the first one.

Every statement rests on the kernel's premises (`kernel/RULES.md`).

## Licence

GPL-3.0, see `LICENSE`. The class and field names come from CommonLibSSE-NG (GPL-3.0).
