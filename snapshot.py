"""The memory CrashExplainHooks saved at the crash (plugin/src/Snapshot.cpp, CrashExplain-memory.bin beside the log).

It gives the kernel's terms real values: the kernel says which places the failing value went through, this says what each
of them held. It also picks the source that fits where the kernel prints several, finds the entry behind "+?", names an
object from its own function table, and tells what is at the bad address. Memory the file does not hold reads as None.
"""
import bisect
import re
import struct

REGS = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip"]
BLOCK = 256


class Snapshot:
    def __init__(self, data):
        self.blocks, self.maps, self.threads = {}, [], {}
        if data[:8] != b"CXSNAP1\0":
            raise ValueError("not a CrashExplain memory snapshot")
        at = 8
        while at + 16 <= len(data):
            tag, size, value = struct.unpack_from("<4sIQ", data, at)
            body, at = data[at + 16:at + 16 + size], at + 16 + size
            if len(body) < size:
                break  # the game was gone before the file was complete
            if tag == b"EXCP":
                self.fault, self.base, self.size = value, *struct.unpack_from("<QQ", body, 24)
                self.regs = dict(zip(REGS, struct.unpack_from("<17Q", body, 64)))
            elif tag == b"MAPS":
                self.maps = list(struct.iter_unpack("<QQII", body))
            elif tag == b"THRD":
                self.threads[value] = dict(zip(REGS, struct.unpack_from("<17Q", body)))
            elif tag == b"BLKS":
                for i, a in enumerate(struct.unpack_from(f"<{value}Q", body)):
                    self.blocks[a] = body[8 * value + BLOCK * i:8 * value + BLOCK * (i + 1)]
        self.begins = [m[0] for m in self.maps]

    def fits(self, crash):
        """Whether it was saved at the crash the log describes: the same place, with the same registers."""
        return crash.base is not None and self.base == crash.base and all(self.regs.get(r) == v[0] for r, v in crash.regs.items())

    def open_image(self, exe_path, names):
        """The executable's fixed data (function tables and class names), which the snapshot leaves out."""
        self.names, self.image = names, open(exe_path, "rb").read()
        pe = int.from_bytes(self.image[0x3C:0x40], "little")
        n, opt = struct.unpack_from("<H", self.image, pe + 6)[0], struct.unpack_from("<H", self.image, pe + 20)[0]
        self.sections = [struct.unpack_from("<4I", self.image, pe + 24 + opt + 40 * i + 8) for i in range(n)]

    def read(self, a, n):
        out = b""
        while len(out) < n:
            p = a + len(out)
            block = self.blocks.get(p & -BLOCK)
            if block is None:
                return None
            out += block[p % BLOCK:p % BLOCK + n - len(out)]
        return out

    def u64(self, a):
        b = self.read(a, 8)
        return None if b is None else int.from_bytes(b, "little")

    def string(self, a, n=260):
        out = b""
        while len(out) < n and b"\0" not in out:
            b = self.read(a + len(out), 1)
            if b is None:
                return None
            out += b
        out = out.split(b"\0")[0]
        return out.decode("latin-1") if len(out) >= 4 and re.fullmatch(rb"[ -~]+", out) else None

    def fixed(self, rva, n):
        for size, va, raw_size, raw in self.sections:
            if va <= rva and rva + n <= va + raw_size:
                return self.image[raw + rva - va:raw + rva - va + n]
        return None

    def state(self, a):
        """What is at an address: 'free', 'reserved', 'fixed' (readable only), 'data', or 'closed' (may not be read)."""
        i = bisect.bisect_right(self.begins, a) - 1
        if i < 0 or a >= self.maps[i][1]:
            return "free"
        protect = self.maps[i][2] & 0xFF
        return "reserved" if not protect else "closed" if protect == 1 or self.maps[i][2] & 0x100 else "data" if protect in (4, 8, 0x40, 0x80) else "fixed"

    def class_at(self, a):
        """The class of the object around a, from the function table at a, and how far inside the object a is -> (class, offset) or None."""
        table = self.u64(a)
        if table is None or not self.base + 8 <= table < self.base + self.size:
            return None
        col = self.fixed(table - self.base - 8, 8)
        col = col and int.from_bytes(col, "little") & 0xFFFFFFFF  # an address for the preferred image base 0x140000000
        info = col and self.fixed(col - 0x40000000, 24)
        if not info or struct.unpack_from("<I", info)[0] != 1:
            return None
        name = (self.fixed(struct.unpack_from("<I", info, 12)[0] + 16, 120) or b"").split(b"\0")[0]
        m = re.fullmatch(rb"\.\?A[VU](\w+)@@", name)
        return (m[1].decode(), struct.unpack_from("<I", info, 4)[0]) if m else None

    def describe(self, v):
        """A value the way Crash Logger prints one -> (value, what it is, detail lines)."""
        found = self.class_at(v)
        if found:
            cls, off = found
            part = self.names.parts(cls).get(off) if off else None
            return v, f"({part or 'void'}*) in {cls}" if off else f"({cls}*)", self.form(v - off, cls)
        text = self.string(v)
        return v, f'(char*) "{text}"' if text else "(void*)" if self.state(v) != "free" else f"(size_t) [{v}]", []

    def form(self, a, cls):
        """The FormID and the plugins that hold a game record (TESForm: files at +8, FormID at +0x14)."""
        if (self.names.field(cls, 0x14) or ("",))[0] != "formID":
            return []
        fid, array = self.read(a + 0x14, 4), self.u64(a + 8)
        out = [f"FormID: 0x{int.from_bytes(fid, 'little'):08X}"] if fid else []
        head = array and self.read(array, 12)
        if head:
            data, n = struct.unpack("<QI", head)
            files = [f and self.string(f + 0x58) for f in (self.u64(data + 8 * i) for i in range(min(n, 64)))]
            if files and all(f and re.search(r"(?i)\.es[mpl]$", f) for f in files):
                out += [f'File: "{files[-1]}"', "Modified by: " + " -> ".join(files)]
        return out

    # ------------------------------------------------------------ the kernel's terms

    def address(self, p, known):
        """The address a place of the kernel's printing stands for; known: place -> the log's value for it, or None."""
        raw = known(p)
        if raw:
            return raw[0]
        if p[0] == "image":
            return self.base + p[1]
        if p[0] in ("load", "plus") and p[2] is not None:
            a = self.address(p[1], known)
            return None if a is None else a + p[2] if p[0] == "plus" else self.u64(a + p[2])
        return None

    def settle(self, p, want, known):
        """p with its open choices closed by what memory held: the one source, or the one entry, that has the value `want`."""
        if want is None:
            return p
        if p[0] == "or":
            fit = [x for x in p[1] if self.address(x, known) == want]
            return fit[0] if len(fit) == 1 else p
        if p[0] == "load" and p[2] is None:
            a = self.address(p[1], known)
            at = [o for o in range(0, 0x1000, 8) if self.u64(a + o) == want] if a is not None and want >= 0x10000 else []
            return ("load", p[1], at[0]) if len(at) == 1 else p
        return p

    def sharing(self, a, start):
        """How many other threads had the object at a, or a place inside it, in a register."""
        return sum(any(start <= v <= a for r, v in regs.items() if r not in ("rsp", "rip")) for regs in self.threads.values())
