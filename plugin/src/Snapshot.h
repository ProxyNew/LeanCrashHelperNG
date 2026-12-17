// The crash-time memory snapshot (Snapshot.cpp): Windows only, so a test can link it without the game.
#pragma once
#include "Hooks.h"

#include <cstdint>

namespace snapshot
{
	void Setup(const wchar_t* out);
	void Root(uintptr_t place);              // a game global the code on the call stack names: saved, and followed like a register
	void Write(const EXCEPTION_POINTERS* e);  // once per fault address and session
}  // namespace snapshot
