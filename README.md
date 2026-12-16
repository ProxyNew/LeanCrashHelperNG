# CrashExplain

Reads a Crash Logger SSE log of Skyrim SE 1.6.1170 and says where the bad value came from: for each register of the
faulting instruction (or, when the fault is in another DLL, each argument the nearest game code passed), the path from
its root through every pointer read, frame by frame up the call stack, with the live value and type the log shows at
each step.

```
EXCEPTION_ACCESS_VIOLATION at SkyrimSE.exe+7AF954: mov rcx, [rcx+rbp*8]; it tried to read 0x0193A601BC40

rcx = 0x18ba6202500 void*
  [global 31a7530] -> [+?] = 0x18ba77fd8c0 ActorKnowledge* -> [+0x28] = 0x18ba6202500 void*
  through: 7af830 (ID 42710) <- 7af410 (ID 42703) at 7af43b

rbp = 0xfffc32e8 size_t
  an integer (a count, index or flag; the kernel tracks no more of it)
```

Here: the faulting read indexes the array at `+0x28` of an ActorKnowledge taken from the list behind global `31a7530`,
with an index that is negative as a 32-bit number. A second log of the same run, which faults in `VCRUNTIME140.dll`,
shows the same function copying from the same array: two crashes, one cause.

Version 0.7.0.

## Use

```
python -I crashexplain.py <crash log> --exe <unpacked SkyrimSE.exe 1.6.1170> [--html <page.html> [--data <Skyrim>\Data]]
```

`--html` also writes the explanation for a person as one page, in the game's and a modder's terms: a one-line verdict
(what the game expected and what it found), the game system the crash is in, each step of where the bad value came
from named by the game's own classes and fields ("the list pendingRefs of the NavMeshObstacleManager: a list of placed
objects"), the log's values described ("two decimal numbers, not an address"), the SKSE plugins on the call stack, the
records and plugin files Crash Logger found nearby, which plugin's version of each record on the crash path the game
used (the last in Crash Logger's "Modified by" chain), and how sure the steps are.

`--data` reads the player's Data folder (read only): for each mesh on the crash path, whether a loose file or which
archive supplies it, and, for every plugin in the log's load order, the header problems known to crash: a plugin
saved in the old LE format (form version 43) and a light (ESL) plugin that adds records with IDs above 0xFFF. It also
names the SKSE plugins whose DLL holds the crashing function's Address Library ID, its address or the exact address
as a constant: plugins store the game code they patch that way, so these are the plugins that may patch it.

When the instruction the log shows at a fault in the game is not the game's own instruction there, the game's code was
changed in memory (in practice by an SKSE plugin, often one built for another game version); the tool says so instead
of reading the file's code, which does not apply. Under
MO2, point it at the folder the game sees; the tool does not name the mod folder a file came from. The kernel's own notes sit under
"Technical details".

The names need two tables in `cache/`, neither shipped here:

- `game-names.tsv.gz`: class fields, which class a global holds and function names, built from CommonLibSSE-NG
  (GPL-3.0) as extracted by EffectMap: `python -I gamenames.py <EffectMap>/out/commonlib <unpacked SkyrimSE.exe>`.
  Without it the page still renders, with offsets instead of field names.
- `skyrimae.rename`: the Address Library Database's community function names (no stated licence), downloaded on the
  first `--html` run.

`--exe` may be left out when `CRASHEXPLAIN_EXE` names the executable. It must be the unpacked one (the Steam executable
is encrypted on disk; Steamless unpacks it). The first run checks the whole game once (about a minute) and keeps every
fact in `cache/`; each log after that takes about a second.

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

## The kernel copy

`kernel/` is EffectMap's `rust/` at commit b8cebd4 (branch `work/rules`), with three additions that change no rule:
the fact types derive serde; `effectkernel all ... save=<file>` writes every fact as the kernel holds it; and
`effectkernel at <exe> <saved facts> show=... at=... [loose]` answers for a few functions with the saved facts for their
callees. `loose` takes a direct call of a function with no fact as a call of a function not known here (the kernel's
existing rule for a called pointer), so the walk goes on past it; the report lists those functions. Checked: the
kernel's 334 cases pass, a whole-game run gives the same 154,305 facts, and 3,000 functions checked again from the
saved file give the same text.

`data/axioms-1170.tsv` is EffectMap's axioms file at the same commit; `data/functions-1.6.1170.txt` is its list of
function starts.

## Known limits

- Skyrim SE 1.6.1170 only; a log of another version is refused.
- Crash Logger SSE's log layouts (tested with v1-15, v1-24 and v1-25).
- Integers are not traced: a bad index or count is named as an integer, not followed to where it was computed.
- A frame whose every path to the call passes an instruction the kernel refuses has no values; the chain stops there.
- Values in a function without a fact cover only the paths the kernel follows.
- A global is named only when EffectMap's memory dump saw it hold an object; others show by rva.
- Field names cover the classes CommonLibSSE-NG lays out; a field it does not name shows by offset. Both name sources
  are community reverse engineering and can be wrong.
- The verdict line covers a few patterns (null, two floats, an invalid address read as a function table, a negative
  index, a call to 0); other crashes get the steps without a verdict.
- `--data` reads only uncompressed plugin headers and record headers, and archives of version 104 and 105 with stored
  names; a mesh's source ignores the order the game loads archives in when several hold it (it lists them all).
- A crash with no game code on the call stack at all is refused, also when it is inside an SKSE plugin (17 of 426
  logs, mostly drivers and system DLLs).
- The plugin scan misses plugins that find their patch site by a byte pattern, and plugins built for another game
  version (they hold that version's ID or address); a match means a plugin may patch there, not that it does.
- A call stack is followed only through probable game frames in an unbroken run from the first one.

Every statement rests on the kernel's premises (`kernel/RULES.md`).
