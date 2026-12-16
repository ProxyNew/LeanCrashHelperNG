// Stands in for the game: sets up the scan (Hooks.cpp) on this exe, hooks two of its own functions the way plugins
// do, crashes inside them and checks the report names both hooks and where they lead.
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <windows.h>

#include "../src/Hooks.h"

uint8_t*      g_tramp;
void*         g_into;  // where the trampoline leads: a function of another module (ntdll)
volatile int* g_null;

void Write(void* at, const uint8_t* bytes, size_t n)
{
	DWORD old;
	VirtualProtect(at, n, PAGE_EXECUTE_READWRITE, &old);
	memcpy(at, bytes, n);
	VirtualProtect(at, n, old, &old);
}

__declspec(noinline) void Crash();
__declspec(noinline) void Caller();

// Crash's own entry becomes jmp [slot], a 6-byte jump through a data slot holding kernel32's Sleep (Crash has
// already started and its return address lies past those bytes, so the jump never runs).
uintptr_t                 g_slot;
__declspec(noinline) void ArmCrash()
{
	g_slot = reinterpret_cast<uintptr_t>(GetProcAddress(GetModuleHandleA("kernel32.dll"), "Sleep"));
	uint8_t       b[6] = { 0xFF, 0x25 };
	const int32_t rel = static_cast<int32_t>(reinterpret_cast<intptr_t>(&g_slot) - (reinterpret_cast<intptr_t>(&Crash) + 6));
	memcpy(b + 2, &rel, 4);
	Write(reinterpret_cast<void*>(&Crash), b, sizeof b);
}

__declspec(noinline) void Crash()
{
	ArmCrash();
	*g_null = 1;  // the access violation
	ArmCrash();
}

// Caller's entry becomes a 5-byte jump to a trampoline in memory no module owns, which leads into another module.
__declspec(noinline) void Caller()
{
	uint8_t       b[5] = { 0xE9 };
	const int32_t rel = static_cast<int32_t>(reinterpret_cast<intptr_t>(g_tramp) - (reinterpret_cast<intptr_t>(&Caller) + 5));
	memcpy(b + 1, &rel, 4);
	Write(reinterpret_cast<void*>(&Caller), b, sizeof b);
	Crash();
	g_null = nullptr;
}

int main()
{
	char dir[MAX_PATH];
	GetModuleFileNameA(nullptr, dir, MAX_PATH);
	*(strrchr(dir, '\\') + 1) = 0;
	char out[MAX_PATH];
	snprintf(out, sizeof out, "%sCrashExplain-hooks.txt", dir);
	DeleteFileA(out);
	g_into = reinterpret_cast<void*>(GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlGetVersion"));
	wchar_t wout[MAX_PATH];
	MultiByteToWideChar(CP_ACP, 0, out, -1, wout, MAX_PATH);
	hooks::Setup(wout);
	AddVectoredExceptionHandler(1, &hooks::OnException);
	// The trampoline: within 2 GB of this image so a rel32 reaches it, holding jmp [rip+0] -> g_into.
	const uintptr_t base = reinterpret_cast<uintptr_t>(GetModuleHandleA(nullptr));
	for (uintptr_t a = base - 0x10000000; !g_tramp && a > base - 0x70000000; a -= 0x100000)
		g_tramp = static_cast<uint8_t*>(VirtualAlloc(reinterpret_cast<void*>(a), 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
	if (!g_tramp)
		return puts("FAIL: no trampoline memory near the image"), 1;
	const uint8_t jmp[6] = { 0xFF, 0x25, 0, 0, 0, 0 };
	memcpy(g_tramp, jmp, 6);
	memcpy(g_tramp + 6, &g_into, 8);
	__try {
		Caller();
	} __except (EXCEPTION_EXECUTE_HANDLER) {
	}
	char  text[4096] = {};
	FILE* f = nullptr;
	fopen_s(&f, out, "rb");
	if (!f)
		return puts("FAIL: no report written"), 1;
	fread(text, 1, sizeof text - 1, f);
	fclose(f);
	fputs(text, stdout);
	char want1[128], want2[64];
	snprintf(want1, sizeof want1, "hook HookTest.exe+%llX 5 jmp ntdll.dll+",
		static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(&Caller) - base));
	snprintf(want2, sizeof want2, "hook HookTest.exe+%llX 6 jmp ", static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(&Crash) - base));
	const bool ok = strstr(text, want1) && strstr(text, " through ") && strstr(text, want2) && strstr(text, "exception C0000005") &&
	                (strstr(text, "KERNEL32.DLL+") || strstr(text, "kernel32.dll+") || strstr(text, "KERNELBASE.dll+"));
	puts(ok ? "PASS" : "FAIL: the report does not name both hooks");
	return ok ? 0 : 1;
}
