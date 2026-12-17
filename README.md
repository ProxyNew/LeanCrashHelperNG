# Lean Crash Helper NG

Explains a Skyrim crash in plain words: what failed, where the bad value came from, which mods and records were involved,
and what to do next. It reads the log that [Crash Logger](https://www.nexusmods.com/skyrimspecialedition/mods/59818)
writes and opens a page in your browser after a crash.

```
EXCEPTION_ACCESS_VIOLATION at SkyrimSE.exe+9EB37F: mov r10, [rdi]; it tried to read 0x000000000001
The game tried to use an object from what OStim.dll handed the game, but found the small number 1 instead. [...]
What to do: 1. Check that OStim.dll (the log shows version 7.5.1) is its newest build and the one made for Skyrim 1.6.1170. [...]
```

## Use

Skyrim SE/AE 1.5.97, 1.6.640, 1.6.1170, 1.6.1179 (GOG) and 1.7.104, and Skyrim VR 1.4.15 have a data file. A crash of
another version is explained from the log alone.

- **Automatic:** install `LeanCrashHelperNG X.Y.Z.zip` and the `Data for Skyrim` file of your game version as mods, beside
  Crash Logger. The page opens when the game has crashed and closed. The settings are in `LeanCrashHelperNG.ini`.
- **An older log, or someone else's:** start `SKSE/Plugins/LeanCrashHelperNG/LeanCrashHelperNG.exe` and choose the log.
  `LeanCrashHelperNG Manual X.Y.Z.zip` is that program alone, with the data of every version; unpack it anywhere.

It writes only into the crash log folder, changes no game file, and sends nothing. `LeanCrashHelperNG-memory.bin` can hold
text from the game, such as folder and character names; keep that in mind before you share it.

## How it works

| Folder | What it is |
| --- | --- |
| `kernel/` | Reads the game's machine code and works out, for each instruction, what every register and stack slot holds in terms of the function's inputs. [RULES.md](kernel/RULES.md) states its rules and assumptions. |
| `gameindex.py`, `gamenames.py`, `data/` | Build the data file of a game version: the kernel's answers, and the names of classes, fields and functions. It holds no game code. |
| `plugin/src/` | The SKSE plugin. At a crash it records which DLLs changed the game code on the call stack, and the memory around the crash. It starts the reader with the game. |
| `plugin/reader/` | The reader, `LeanCrashHelperNG.exe`. It joins the kernel's answers over the call stack, puts the log's values beside them, and writes the page. |

The reader has no list of known crashes. It translates every kind of error, value and source into words and builds the
answer from those parts. A suspect is *part of the crash* when it is the failing code, or supplied or held the failing
value. Anything else is shown as a lead.

The plugin hooks no game function and reads no game address, so one DLL serves SE, AE and VR. It cannot tell a crash from
a memory error that a mod causes and recovers from, so it writes its files then too. That holds up the thread with the
error for up to about 0.4 seconds, normally once per place in the code.

## Build

You need Visual Studio with C++, CMake, Ninja, [vcpkg](https://github.com/microsoft/vcpkg) and the `ng` branch of
[CommonLibSSE-NG](https://github.com/alandtse/CommonLibVR/tree/ng) with its submodules. Copy
`plugin/local-env-TEMPLATE.cmake` to `plugin/local-env.cmake` and fill in the two paths. Then, in an *x64 Native Tools
Command Prompt* in `plugin/`:

```
cmake --preset release
cmake --build --preset release
```

That builds the plugin and the reader. The tests need neither CommonLibSSE-NG nor the game, and run on every push:

```
cmake -S tests -B tests/build -A x64 -DCMAKE_TOOLCHAIN_FILE=<vcpkg>/scripts/buildsystems/vcpkg.cmake -DVCPKG_TARGET_TRIPLET=x64-windows-static-md
cmake --build tests/build --config RelWithDebInfo
ctest --test-dir tests/build -C RelWithDebInfo
```

The data files need Python, Rust and an unpacked executable of the game version:

```
cd kernel && cargo build --release && cd ..
python -I gameindex.py <version> <unpacked game executable>
python -I gamenames.py <folder of the tables> <unpacked SkyrimSE.exe 1.6.1170> <CommonLibSSE-NG include folder>
python -I gamenames.py carry <version> <map.tsv>
python -I package.py plugin/build/relwithdebinfo-windows-msvc
```

`gamenames.py` describes its input tables, which are not in this repository. `package.py` writes the downloads into `build/`.

## Limits

- The log and the memory file show the moment of the crash, not who damaged the memory earlier. The page then names the
  part of the game and what to test first.
- Only the game's own code is traced. The trace stops at the first DLL on the call stack, and at a call a DLL changed.
- Numbers such as a bad index or count are named, but not followed to where they were computed.
- A DLL that handed the game a bad value may only have passed it on.
- Class, field and function names come from CommonLibSSE-NG, which is community reverse engineering and can be wrong.
  1.6.1170 is the reference; the other versions have fewer names and fewer functions covered.
- Nothing is recorded after a stack overflow or an unhandled C++ error; the log alone is explained.

## Licence

GPL-3.0, see [LICENSE](LICENSE). The class and field names come from CommonLibSSE-NG (GPL-3.0). It also uses Zydis (MIT),
PCRE2 and liblzma; their licences are in the download's `LICENSE.txt`.
