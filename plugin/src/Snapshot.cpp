// At a crash, saves the memory LeanCrashHelperNG needs to follow the bad value with real values: what the registers, the
// stack and the globals used by the code on the call stack point to, level by level outwards until the buffer is full;
// which addresses exist at all; and the other threads' registers and innermost stack. It only reads. Everything is
// copied with ReadProcessMemory, which fails instead of faulting when memory goes away meanwhile.
//
// File: "CXSNAP1\0", then sections {u32 tag, u32 bytes, u64 value} + data, little endian:
//   EXCP (value: fault address)  u64 code, accessed address, access kind, game base, game size, thread; u8 time[16]; CONTEXT registers
//   MAPS  Region[]: every part of the address space that is not free
//   THRD (value: thread id)      registers, then the stack from rsp
//   BLKS  u64 address[n], then n blocks of 256 bytes
#include "Snapshot.h"

#include <tlhelp32.h>

#include <algorithm>
#include <cstring>

namespace
{
	constexpr size_t kBlock = 256, kBlocks = 1 << 16, kSlots = kBlocks * 2, kRegions = 1 << 18, kStack = 0x8000, kOther = 0x2000;
	constexpr int    kRegs = 17;  // rax rcx rdx rbx rsp rbp rsi rdi r8-r15 rip, as they lie in CONTEXT

	struct Region
	{
		uint64_t begin, end;
		uint32_t protect, type;  // protect 0: reserved, not usable
	};
	struct Work  // committed only once a crash happens
	{
		uint8_t   data[kBlocks][kBlock];
		uint64_t  at[kBlocks];
		uint64_t  seen[kSlots];
		Region    regions[kRegions];
		uint8_t   stack[kOther];
	};

	wchar_t   g_out[MAX_PATH];
	uintptr_t g_roots[4096], g_done[32];
	size_t    g_nRoots, g_nDone, g_nBlocks, g_nRegions;
	Work*     g_w;
	HANDLE    g_file;
	ULONGLONG g_until;  // saving memory stops then with what it has: the game stands still meanwhile

	bool Copy(uint64_t from, void* to, size_t n)
	{
		SIZE_T got = 0;
		return ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<const void*>(from), to, n, &got) && got == n;
	}

	void Bytes(const void* p, size_t n)
	{
		DWORD written = 0;
		WriteFile(g_file, p, static_cast<DWORD>(n), &written, nullptr);
	}

	void Section(const char (&tag)[5], size_t bytes, uint64_t value)
	{
		const uint32_t size = static_cast<uint32_t>(bytes);
		Bytes(tag, 4), Bytes(&size, 4), Bytes(&value, 8);
	}

	void MapMemory()
	{
		MEMORY_BASIC_INFORMATION m;
		g_nRegions = 0;
		for (uint64_t p = 0; g_nRegions < kRegions && VirtualQuery(reinterpret_cast<void*>(p), &m, sizeof m); p += m.RegionSize) {
			p = reinterpret_cast<uint64_t>(m.BaseAddress);
			if (m.State != MEM_FREE)
				g_w->regions[g_nRegions++] = { p, p + m.RegionSize, m.State == MEM_COMMIT ? m.Protect : 0, m.Type };
		}
	}

	// Whether a value is the address of data worth saving: readable, and not a module's fixed part, which its file holds.
	bool Data(uint64_t p)
	{
		const Region* end = g_w->regions + g_nRegions;
		const Region* r = std::upper_bound(static_cast<const Region*>(g_w->regions), end, p, [](uint64_t v, const Region& x) { return v < x.end; });
		constexpr uint32_t writable = PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
		return r != end && p >= r->begin && r->protect && !(r->protect & (PAGE_NOACCESS | PAGE_GUARD)) && (r->type != MEM_IMAGE || (r->protect & writable));
	}

	void Save(uint64_t p, size_t n)
	{
		if (p >> 47)  // no address of a program; near the top, b would wrap to 0 and walk all of memory
			return;
		for (uint64_t b = p & ~(kBlock - 1); b < p + n && g_nBlocks < kBlocks && GetTickCount64() < g_until; b += kBlock) {
			size_t slot = (b / kBlock * 0x9E3779B97F4A7C15ull) >> 47;  // the top 17 bits: kSlots
			while (g_w->seen[slot] && g_w->seen[slot] != b) slot = (slot + 1) % kSlots;
			if (g_w->seen[slot] || !Data(b) || !Copy(b, g_w->data[g_nBlocks], kBlock))
				continue;
			g_w->seen[slot] = b;
			g_w->at[g_nBlocks++] = b;
		}
	}

	void OtherThreads()
	{
		const HANDLE list = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
		if (list == INVALID_HANDLE_VALUE)
			return;
		THREADENTRY32 t{ sizeof t };
		for (BOOL more = Thread32First(list, &t); more; more = Thread32Next(list, &t)) {
			if (t.th32OwnerProcessID != GetCurrentProcessId() || t.th32ThreadID == GetCurrentThreadId())
				continue;
			const HANDLE thread = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT, FALSE, t.th32ThreadID);
			if (!thread)
				continue;
			CONTEXT c{};
			c.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
			size_t n = 0;
			if (SuspendThread(thread) != static_cast<DWORD>(-1)) {  // nothing between here and ResumeThread may wait for a lock
				if (GetThreadContext(thread, &c))
					for (n = kOther; n && !Copy(c.Rsp, g_w->stack, n); n /= 2) {}
				ResumeThread(thread);
			}
			CloseHandle(thread);
			if (n) {
				Section("THRD", kRegs * 8 + n, t.th32ThreadID);
				Bytes(&c.Rax, kRegs * 8), Bytes(g_w->stack, n);
			}
		}
		CloseHandle(list);
	}
}  // namespace

namespace snapshot
{
	void Setup(const wchar_t* out) { wcsncpy_s(g_out, out, _TRUNCATE); }

	void Root(uintptr_t place)
	{
		if (g_nRoots < std::size(g_roots))
			g_roots[g_nRoots++] = place;
	}

	void Write(const EXCEPTION_POINTERS* e)
	{
		const size_t    roots = g_nRoots;
		const uintptr_t fault = reinterpret_cast<uintptr_t>(e->ExceptionRecord->ExceptionAddress);
		g_nRoots = 0;
		const auto done = g_done + std::min(g_nDone, std::size(g_done));  // not the empty slots: a call through a null pointer faults at 0
		if (std::find(g_done, done, fault) != done)
			return;  // an error some code handles again and again costs one snapshot
		g_done[g_nDone++ % std::size(g_done)] = fault;
		g_w = static_cast<Work*>(VirtualAlloc(nullptr, sizeof(Work), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
		if (!g_w)
			return;
		g_file = CreateFileW(g_out, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
		if (g_file != INVALID_HANDLE_VALUE) {
			const CONTEXT&          c = *e->ContextRecord;
			const EXCEPTION_RECORD& x = *e->ExceptionRecord;
			const uint64_t          base = reinterpret_cast<uint64_t>(GetModuleHandleW(nullptr));
			const auto*             nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + reinterpret_cast<const IMAGE_DOS_HEADER*>(base)->e_lfanew);
			const bool              access = x.ExceptionCode == EXCEPTION_ACCESS_VIOLATION && x.NumberParameters > 1;
			const uint64_t          head[] = { x.ExceptionCode, access ? x.ExceptionInformation[1] : 0, access ? x.ExceptionInformation[0] : 0, base,
								 nt->OptionalHeader.SizeOfImage, GetCurrentThreadId() };
			SYSTEMTIME              now;
			GetLocalTime(&now);
			Bytes("CXSNAP1", 8);
			Section("EXCP", sizeof head + sizeof now + kRegs * 8, fault);
			Bytes(head, sizeof head), Bytes(&now, sizeof now), Bytes(&c.Rax, kRegs * 8);
			OtherThreads();  // first: they run on while the rest is saved
			MapMemory();
			Section("MAPS", g_nRegions * sizeof(Region), 0);
			Bytes(g_w->regions, g_nRegions * sizeof(Region));
			g_nBlocks = 0, g_until = GetTickCount64() + 500;
			for (int i = 0; i < kRegs; ++i) Save((&c.Rax)[i] - kBlock, kBlock * 5);  // also what lies just before a pointer
			Save(c.Rsp, kStack);
			for (size_t i = 0; i < roots; ++i) Save(g_roots[i], 8);
			for (size_t i = 0; i < g_nBlocks && g_nBlocks < kBlocks && GetTickCount64() < g_until; ++i) {  // g_nBlocks grows: level by level outwards
				for (size_t k = 0; k < kBlock; k += 8) {
					const uint64_t v = *reinterpret_cast<const uint64_t*>(g_w->data[i] + k);
					if (!(v & 7) && Data(v))
						Save(v, kBlock + 1);
				}
			}
			Section("BLKS", g_nBlocks * (8 + kBlock), g_nBlocks);
			Bytes(g_w->at, g_nBlocks * 8), Bytes(g_w->data, g_nBlocks * kBlock);
			CloseHandle(g_file);
		}
		VirtualFree(g_w, 0, MEM_RELEASE);
		g_w = nullptr;
	}
}  // namespace snapshot
