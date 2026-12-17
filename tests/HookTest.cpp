// Stands in for the game: sets up the scan (Hooks.cpp) on this exe, hooks two of its own functions the way plugins
// do, crashes inside them and checks the report names both hooks and where they lead.
#include <cstdint>
#include <malloc.h>
#include <cstdio>
#include <cstring>
#include <string>
#include <windows.h>

#include "Snapshot.h"

uint8_t*      g_tramp;
void*         g_into;  // where the trampoline leads: a function of another module (ntdll)
volatile int* g_null;
char* volatile* volatile g_chain;  // a global Crash uses -> an object -> a text only the memory snapshot can reach
const char    kMark[] = "behind two pointers";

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
	if (!g_chain)
		return;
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

// The snapshot has every section and the text that only following two pointers from a global leads to.
int CheckSnapshot(const wchar_t* path)
{
	FILE* f = nullptr;
	std::string saved;
	if (_wfopen_s(&f, path, L"rb"), !f)
		return puts("FAIL: no memory snapshot written"), 1;
	for (static char part[65536]; const size_t n = fread(part, 1, sizeof part, f);) saved.append(part, n);
	fclose(f);
	std::string mark(kMark, sizeof kMark);
	for (char& c : mark) c ^= 0x55;
	for (const std::string& want : { std::string("CXSNAP1\0EXCP", 12), std::string("THRD"), std::string("MAPS"), std::string("BLKS"), mark })
		if (saved.find(want) == std::string::npos)
			return printf("FAIL: the memory snapshot (%zu bytes) lacks %.12s\n", saved.size(), want.c_str()), 1;
	printf("PASS, memory snapshot %zu bytes\n", saved.size());
	return 0;
}

char    g_out[MAX_PATH];
wchar_t g_memory[MAX_PATH];

int Check()
{
	const uintptr_t base = reinterpret_cast<uintptr_t>(GetModuleHandleA(nullptr));
	char  text[4096] = {};
	FILE* f = nullptr;
	fopen_s(&f, g_out, "rb");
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
	if (!ok)
		return puts("FAIL: the report does not name both hooks"), 1;
	// Registers just below the top of the address space: saving what is around them must end there, not go on from address 0
	CONTEXT          c{};
	EXCEPTION_RECORD x{ .ExceptionCode = EXCEPTION_ILLEGAL_INSTRUCTION, .ExceptionAddress = &c };
	for (int i = 0; i < 17; ++i) (&c.Rax)[i] = static_cast<DWORD64>(-1100);
	EXCEPTION_POINTERS both{ &x, &c };
	const int          result = CheckSnapshot(g_memory);
	const ULONGLONG    start = GetTickCount64();
	snapshot::Write(&both);
	if (GetTickCount64() - start > 250)  // under the 500 ms after which saving stops
		return printf("FAIL: a snapshot took %llu ms\n", GetTickCount64() - start), 1;
	return result;
}

// Another crash logger without Crash Logger: added after the plugin, its filter calls the one it replaced, so the two lead to each other
LPTOP_LEVEL_EXCEPTION_FILTER g_before;

LONG WINAPI Chained(EXCEPTION_POINTERS* e)
{
	static int calls;
	if (++calls > 2)
		puts("FAIL: the filters call each other without end"), ExitProcess(1);
	g_before(e);
	ExitProcess(Check());
}

int main(int argc, char**)
{
	const bool chained = argc > 1;
	char dir[MAX_PATH];
	GetModuleFileNameA(nullptr, dir, MAX_PATH);
	*(strrchr(dir, '\\') + 1) = 0;
	snprintf(g_out, sizeof g_out, "%sLeanCrashHelperNG-hooks.txt", dir);
	DeleteFileA(g_out);
	g_into = reinterpret_cast<void*>(GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlGetVersion"));
	wchar_t wout[MAX_PATH];
	MultiByteToWideChar(CP_ACP, 0, g_out, -1, wout, MAX_PATH);
	hooks::Setup(wout);
	swprintf_s(g_memory, L"%.*sLeanCrashHelperNG-memory.bin", static_cast<int>(wcsrchr(wout, L'\\') + 1 - wout), wout);
	DeleteFileW(g_memory);
	snapshot::Setup(g_memory);
	char* text2 = static_cast<char*>(_aligned_malloc(4096, 256));  // in one block of the snapshot: blocks next to each other in memory need not be in the file
	for (size_t i = 0; i < sizeof kMark; ++i) text2[i] = kMark[i] ^ 0x55;  // kept apart from the constant in this exe
	char** object = static_cast<char**>(calloc(64, sizeof(char*)));
	object[20] = text2, g_chain = object, text2 = nullptr, object = nullptr;
	CloseHandle(CreateThread(nullptr, 0, [](void*) -> DWORD { Sleep(INFINITE); return 0; }, nullptr, 0, nullptr));
	Sleep(50);
	// Like Crash Logger: at every error puts its filter for unhandled ones in place. That runs after the plugin's, and the test ends in it
	if (!chained) AddVectoredExceptionHandler(1, [](EXCEPTION_POINTERS*) -> LONG {
		SetUnhandledExceptionFilter([](EXCEPTION_POINTERS*) -> LONG { ExitProcess(Check()); });
		return EXCEPTION_CONTINUE_SEARCH;
	});
	AddVectoredExceptionHandler(0, &hooks::OnException);
	if (chained) AddVectoredExceptionHandler(0, [](EXCEPTION_POINTERS*) -> LONG {
		if (const auto before = SetUnhandledExceptionFilter(Chained); before != Chained)
			g_before = before;
		return EXCEPTION_CONTINUE_SEARCH;
	});
	const ULONGLONG start = GetTickCount64();
	for (int i = 0; i < 10000; ++i) {
		__try {
			*g_null = 1;
		} __except (EXCEPTION_EXECUTE_HANDLER) {
		}
	}
	if (GetTickCount64() - start > 2000 || GetFileAttributesA(g_out) != INVALID_FILE_ATTRIBUTES || GetFileAttributesW(g_memory) != INVALID_FILE_ATTRIBUTES)
		return puts("FAIL: errors the program recovered from took long or left a file"), 1;
	// The trampoline: within 2 GB of this image so a rel32 reaches it, holding jmp [rip+0] -> g_into.
	const uintptr_t base = reinterpret_cast<uintptr_t>(GetModuleHandleA(nullptr));
	for (uintptr_t a = base - 0x10000000; !g_tramp && a > base - 0x70000000; a -= 0x100000)
		g_tramp = static_cast<uint8_t*>(VirtualAlloc(reinterpret_cast<void*>(a), 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
	if (!g_tramp)
		return puts("FAIL: no trampoline memory near the image"), 1;
	const uint8_t jmp[6] = { 0xFF, 0x25, 0, 0, 0, 0 };
	memcpy(g_tramp, jmp, 6);
	memcpy(g_tramp + 6, &g_into, 8);
	Caller();
	return puts("FAIL: the crash did not end the program"), 1;
}
