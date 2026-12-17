// The crash-time hook scan (Hooks.cpp): Windows and Zydis only, so a test can link it without the game.
#pragma once
#ifndef NOMINMAX
#	define NOMINMAX
#endif
#include <windows.h>

namespace hooks
{
	void          Setup(const wchar_t* out);           // the game image is this process's exe; the report goes to out
	LONG CALLBACK OnException(EXCEPTION_POINTERS* e);  // a vectored handler, to run last: has both files written if the error ends the game
}  // namespace hooks
