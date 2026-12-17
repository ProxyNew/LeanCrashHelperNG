// LeanCrashHelperNG: when the game crashes, lists the game code on the call stack that another DLL has turned into a
// jump or call out of the game, and the DLL it leads to, in LeanCrashHelperNG-hooks.txt beside Crash Logger's log.
//
// It reads no game address or structure, so one build serves every game version (CommonLibSSE-NG for SE, AE and VR). Vanilla game code reaches other modules only
// through its import table, so a jmp or call whose target lies outside the game, by a relative offset or through a
// pointer that is not an import slot, is code another DLL wrote. Bytes changed into anything else are not seen.
#include "Snapshot.h"

#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <initializer_list>

#include <Zydis/Zydis.h>

namespace
{
	constexpr const char* kName = "LeanCrashHelperNG " PLUGIN_VERSION;
	uintptr_t             g_base, g_end, g_iat, g_iatEnd;  // the game image and its import address table
	wchar_t               g_out[MAX_PATH];
	ZydisDecoder          g_dec;
	char                  g_buf[16384];
	size_t                g_len;
	uintptr_t             g_scanned[64];
	int                   g_nScanned, g_hooks;
	volatile LONG         g_busy;
	uintptr_t             g_lastAt;
	ULONGLONG             g_lastTick;
	DWORD                 g_lastThread;
	const EXCEPTION_RECORD* g_lastRecord;
	EXCEPTION_RECORD      g_last;

	void Put(const char* fmt, ...)
	{
		va_list a;
		va_start(a, fmt);
		const int n = vsnprintf(g_buf + g_len, sizeof g_buf - g_len, fmt, a);
		va_end(a);
		if (n > 0)
			g_len = g_len + n < sizeof g_buf ? g_len + n : sizeof g_buf - 1;
	}

	// The bytes [p, p + n) are committed and readable, so a damaged pointer cannot fault inside the crash handler.
	bool Readable(uintptr_t p, size_t n)
	{
		MEMORY_BASIC_INFORMATION m;
		if (!VirtualQuery(reinterpret_cast<void*>(p), &m, sizeof m) || m.State != MEM_COMMIT || (m.Protect & (PAGE_NOACCESS | PAGE_GUARD)))
			return false;
		return p + n <= reinterpret_cast<uintptr_t>(m.BaseAddress) + m.RegionSize;
	}

	HMODULE ModuleOf(uintptr_t p)
	{
		HMODULE m = nullptr;
		GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, reinterpret_cast<LPCWSTR>(p), &m);
		return m;
	}

	// "Module.dll+1A20", or the bare address when no module holds it.
	const char* Where(uintptr_t p, char* out, size_t size)
	{
		char          path[MAX_PATH];
		const HMODULE m = ModuleOf(p);
		if (!m || !GetModuleFileNameA(m, path, MAX_PATH)) {
			snprintf(out, size, "%llX", static_cast<unsigned long long>(p));
			return out;
		}
		const char* slash = strrchr(path, '\\');
		snprintf(out, size, "%s+%llX", slash ? slash + 1 : path, static_cast<unsigned long long>(p - reinterpret_cast<uintptr_t>(m)));
		return out;
	}

	bool Decode(uintptr_t at, ZydisDecodedInstruction& ins, ZydisDecodedOperand* ops)
	{
		size_t n = ZYDIS_MAX_INSTRUCTION_LENGTH;
		while (n && !Readable(at, n)) --n;
		return n && ZYAN_SUCCESS(ZydisDecoderDecodeFull(&g_dec, reinterpret_cast<void*>(at), n, &ins, ops));
	}

	// Where a jmp or call at `at` goes: its target, or 0 when it is not one, goes through an import slot or cannot be read.
	// `imm` is the value the instruction before it moved into a register (mov rax, imm64; jmp rax), else 0.
	uintptr_t Target(uintptr_t at, const ZydisDecodedInstruction& ins, const ZydisDecodedOperand* ops, ZydisRegister immReg, uintptr_t imm)
	{
		if (ins.mnemonic != ZYDIS_MNEMONIC_JMP && ins.mnemonic != ZYDIS_MNEMONIC_CALL)
			return 0;
		const ZydisDecodedOperand& op = ops[0];
		ZyanU64                    abs = 0;
		if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
			return ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&ins, &op, at, &abs)) ? abs : 0;
		if (op.type == ZYDIS_OPERAND_TYPE_REGISTER)
			return op.reg.value == immReg ? imm : 0;
		if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && op.mem.base == ZYDIS_REGISTER_RIP && op.mem.index == ZYDIS_REGISTER_NONE &&
			ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&ins, &op, at, &abs)) && !(abs >= g_iat && abs < g_iatEnd) && Readable(abs, 8))
			return *reinterpret_cast<const uintptr_t*>(abs);
		return 0;
	}

	// The code a jump target leads to: a module's, or, from memory no module owns (a trampoline), where its first jump goes.
	uintptr_t Follow(uintptr_t t)
	{
		for (int depth = 0; depth < 3 && t && !ModuleOf(t); ++depth) {
			uintptr_t     at = t, next = 0, imm = 0;
			ZydisRegister immReg = ZYDIS_REGISTER_NONE;
			for (int k = 0; k < 8 && !next; ++k) {
				ZydisDecodedInstruction ins;
				ZydisDecodedOperand     ops[ZYDIS_MAX_OPERAND_COUNT];
				if (!Decode(at, ins, ops))
					break;
				next = Target(at, ins, ops, immReg, imm);
				immReg = ins.mnemonic == ZYDIS_MNEMONIC_MOV && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE ? ops[0].reg.value : ZYDIS_REGISTER_NONE;
				imm = static_cast<uintptr_t>(ops[1].imm.value.u);
				at += ins.length;
			}
			if (!next)
				break;
			t = next;
		}
		return t;
	}

	void ScanRange(uintptr_t begin, uintptr_t end)
	{
		uintptr_t     at = begin, imm = 0;
		ZydisRegister immReg = ZYDIS_REGISTER_NONE;
		while (at < end) {
			ZydisDecodedInstruction ins;
			ZydisDecodedOperand     ops[ZYDIS_MAX_OPERAND_COUNT];
			if (!Decode(at, ins, ops)) {  // bytes left over from a patch: resynchronise on the next byte
				++at;
				immReg = ZYDIS_REGISTER_NONE;
				continue;
			}
			for (int k = 0; k < ins.operand_count_visible; ++k) {
				ZyanU64 place = 0;
				if (ops[k].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[k].mem.base == ZYDIS_REGISTER_RIP && ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&ins, &ops[k], at, &place)))
					snapshot::Root(place);
			}
			const uintptr_t t = Target(at, ins, ops, immReg, imm);
			if (t && (t < g_base || t >= g_end)) {
				const uintptr_t lead = Follow(t);
				char            a[96], b[96];
				Put("hook %s %u %s %s", Where(at, a, sizeof a), ins.length, ins.mnemonic == ZYDIS_MNEMONIC_CALL ? "call" : "jmp", Where(lead, b, sizeof b));
				if (lead != t)
					Put(" through %llX", static_cast<unsigned long long>(t));
				Put("\n");
				++g_hooks;
			}
			immReg = ins.mnemonic == ZYDIS_MNEMONIC_MOV && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE ? ops[0].reg.value : ZYDIS_REGISTER_NONE;
			imm = static_cast<uintptr_t>(ops[1].imm.value.u);
			at += ins.length;
		}
	}

	// Scans the game function holding pc: its main piece and, when pc is in a split-off piece, that piece too.
	void ScanFunction(uintptr_t pc)
	{
		DWORD64                 image = 0;
		const RUNTIME_FUNCTION* rf = RtlLookupFunctionEntry(pc, &image, nullptr);
		if (!rf || image != g_base)
			return;
		const RUNTIME_FUNCTION* own = rf;
		const uint8_t*          ui = reinterpret_cast<const uint8_t*>(g_base + rf->UnwindData);
		for (int k = 0; k < 8 && ((ui[0] >> 3) & UNW_FLAG_CHAININFO); ++k) {  // a chained piece names its parent after its codes
			rf = reinterpret_cast<const RUNTIME_FUNCTION*>(ui + 4 + ((ui[2] + 1) & ~1) * 2);
			ui = reinterpret_cast<const uint8_t*>(g_base + rf->UnwindData);
		}
		for (const RUNTIME_FUNCTION* piece : { rf, own }) {
			const uintptr_t begin = g_base + piece->BeginAddress;
			bool            seen = false;
			for (int k = 0; k < g_nScanned; ++k) seen |= g_scanned[k] == begin;
			if (seen || g_nScanned == 64)
				continue;
			g_scanned[g_nScanned++] = begin;
			ScanRange(begin, g_base + piece->EndAddress);
		}
	}

	// Moves c to its caller the way the unwinder does; false when the stack cannot be read. A fault in here would reach
	// Crash Logger's handler before our __except, so on a damaged stack the walk ends first.
	bool Up(CONTEXT& c)
	{
		const auto*             stack = reinterpret_cast<const NT_TIB*>(NtCurrentTeb());
		const auto              onStack = [&](DWORD64 p) { return p >= reinterpret_cast<DWORD64>(stack->StackLimit) && p < reinterpret_cast<DWORD64>(stack->StackBase); };
		DWORD64                 image = 0, frameBase = 0;
		const RUNTIME_FUNCTION* rf = RtlLookupFunctionEntry(c.Rip, &image, nullptr);
		if (!onStack(c.Rsp))
			return false;
		if (rf) {
			const int frameRegister = reinterpret_cast<const uint8_t*>(image + rf->UnwindData)[3] & 15;
			if (frameRegister && !onStack((&c.Rax)[frameRegister]))
				return false;
			void* data = nullptr;
			RtlVirtualUnwind(UNW_FLAG_NHANDLER, image, c.Rip, const_cast<RUNTIME_FUNCTION*>(rf), &c, &data, &frameBase, nullptr);
			return true;
		}
		if (!Readable(c.Rsp, 8))  // a leaf or code no module describes: its return address is on top of the stack
			return false;
		c.Rip = *reinterpret_cast<const DWORD64*>(c.Rsp);
		c.Rsp += 8;
		return true;
	}

	// Whether the last reported crash is still being handled, which makes it the one to keep: Crash Logger raises and
	// catches exceptions of its own while it writes its log, on worker threads too. Windows keeps a crash's record on the
	// stack of the thread that crashed, above everything the handlers push, until the handling ends.
	bool StillHandled(const EXCEPTION_POINTERS* e)
	{
		if (!g_lastThread || GetTickCount64() - g_lastTick > 60000)
			return false;
		uintptr_t sp = e->ContextRecord->Rsp;
		if (g_lastThread != GetCurrentThreadId()) {
			const HANDLE thread = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT, FALSE, g_lastThread);
			if (!thread)
				return false;
			CONTEXT c{};
			c.ContextFlags = CONTEXT_CONTROL;
			if (SuspendThread(thread) != static_cast<DWORD>(-1)) {
				if (GetThreadContext(thread, &c))
					sp = c.Rsp;
				ResumeThread(thread);
			}
			CloseHandle(thread);
		}
		const uintptr_t  at = reinterpret_cast<uintptr_t>(g_lastRecord);
		EXCEPTION_RECORD now;  // copied by Windows: the thread may end meanwhile and take its stack with it
		return sp < at && at - sp < 0x100000 && ReadProcessMemory(GetCurrentProcess(), g_lastRecord, &now, sizeof now, nullptr) && !memcmp(&now, &g_last, sizeof now);
	}

	void Report(const EXCEPTION_POINTERS* e)
	{
		SYSTEMTIME now;
		GetLocalTime(&now);
		char a[96];
		g_len = 0, g_nScanned = 0, g_hooks = 0;
		Put("%s\ntime %04u-%02u-%02u %02u:%02u:%02u\nexception %08lX at %s\n", kName, now.wYear, now.wMonth, now.wDay, now.wHour,
			now.wMinute, now.wSecond, e->ExceptionRecord->ExceptionCode, Where(reinterpret_cast<uintptr_t>(e->ExceptionRecord->ExceptionAddress), a, sizeof a));
		CONTEXT c = *e->ContextRecord;  // walk the stack the way the unwinder does, scanning each game frame
		for (int frame = 0; frame < 48 && (c.Rip || !frame); ++frame) {
			ScanFunction(c.Rip);
			if (!Up(c))
				break;
		}
		Put("scanned %d game function piece(s), %d hook(s)\n", g_nScanned, g_hooks);
		const HANDLE f = CreateFileW(g_out, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
		if (f == INVALID_HANDLE_VALUE)
			return;
		DWORD written = 0;
		WriteFile(f, g_buf, static_cast<DWORD>(g_len), &written, nullptr);
		CloseHandle(f);
	}

	// Both files. The same address within two seconds is written once, so an exception some code handles again and again
	// costs little.
	void Write(const EXCEPTION_POINTERS* e)
	{
		const uintptr_t at = reinterpret_cast<uintptr_t>(e->ExceptionRecord->ExceptionAddress);
		const ULONGLONG tick = GetTickCount64();
		if (at == g_lastAt && tick - g_lastTick < 2000)
			return;
		__try {
			if (StillHandled(e))
				return;
			g_lastAt = at, g_lastTick = tick, g_lastThread = GetCurrentThreadId(), g_lastRecord = e->ExceptionRecord, g_last = *g_lastRecord;
			Report(e);
		} __except (EXCEPTION_EXECUTE_HANDLER) {
		}
		__try {
			snapshot::Write(e);
		} __except (EXCEPTION_EXECUTE_HANDLER) {
		}
	}

}  // namespace

namespace hooks
{
	// A crash-type exception: write the files, then let every other handler (Crash Logger's) run as before.
	LONG CALLBACK OnException(EXCEPTION_POINTERS* e)
	{
		switch (e->ExceptionRecord->ExceptionCode) {
		case EXCEPTION_ACCESS_VIOLATION:
		case EXCEPTION_ILLEGAL_INSTRUCTION:
		case EXCEPTION_PRIV_INSTRUCTION:
		case EXCEPTION_INT_DIVIDE_BY_ZERO:
			break;
		default:
			return EXCEPTION_CONTINUE_SEARCH;
		}
		if (InterlockedExchange(&g_busy, 1))  // another thread's crash is being written, or this one is our own fault
			return EXCEPTION_CONTINUE_SEARCH;
		Write(e);
		InterlockedExchange(&g_busy, 0);
		return EXCEPTION_CONTINUE_SEARCH;
	}

	void Setup(const wchar_t* out)
	{
		g_base = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
		const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(g_base + reinterpret_cast<const IMAGE_DOS_HEADER*>(g_base)->e_lfanew);
		g_end = g_base + nt->OptionalHeader.SizeOfImage;
		const IMAGE_DATA_DIRECTORY& iat = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT];
		g_iat = g_base + iat.VirtualAddress, g_iatEnd = g_iat + iat.Size;
		ZydisDecoderInit(&g_dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
		wcsncpy_s(g_out, out, _TRUNCATE);
	}
}  // namespace hooks
