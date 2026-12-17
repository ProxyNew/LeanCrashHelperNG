// LEANCrashHelper.exe. With --watch <process id> <folder of the logs> the plugin started it with the game: it waits for the
// game to end and opens the page when there is a new crash log. Without, the player started it and picks the log in a file
// window, or dropped the log on it.
#include "Reader.h"

#include <Windows.h>

#include <ShlObj.h>
#include <commdlg.h>
#include <shellapi.h>

static File module_folder()
{
	std::wstring path(32768, L'\0');
	path.resize(GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size())));
	return File(path).parent_path();
}

static File documents()  // wherever Windows keeps it (OneDrive moves it)
{
	PWSTR      path = nullptr;
	const File out = SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Documents, 0, nullptr, &path)) ? File(path) : File();
	CoTaskMemFree(path);
	return out;
}

// The newest crash log in the folder or one level below it, or "".
static File newest(const File& a_folder)
{
	File                            out;
	std::filesystem::file_time_type when;
	std::error_code                 failed;
	const auto                      look = [&](const File& a_in) {
        for (const auto& file : std::filesystem::directory_iterator(a_in, failed)) {
            const auto name = lower(utf8(file.path().filename()));
            if (name.starts_with("crash-") && name.ends_with(".log") && (out.empty() || file.last_write_time(failed) > when)) {
                out = file.path();
                when = file.last_write_time(failed);
            }
        }
	};
	look(a_folder);
	for (const auto& below : std::filesystem::directory_iterator(a_folder, failed)) {
		if (below.is_directory(failed)) {
			look(below.path());
		}
	}
	return out;
}

// The log the player picks, or "". The window opens where the newest crash log is.
static File pick()
{
	const auto                      home = documents();
	File                            folder = home;
	std::filesystem::file_time_type when;
	std::error_code                 failed;
	for (const auto& game : std::filesystem::directory_iterator(home / "My Games", failed)) {
		const auto log = game.path().filename().wstring().starts_with(L"Skyrim") ? newest(game.path() / "SKSE") : File();
		if (!log.empty() && (folder == home || std::filesystem::last_write_time(log, failed) > when)) {
			folder = log.parent_path();
			when = std::filesystem::last_write_time(log, failed);
		}
	}
	std::wstring  path(32768, L'\0');
	OPENFILENAMEW ask{ sizeof(ask) };
	ask.lpstrFile = path.data();
	ask.nMaxFile = static_cast<DWORD>(path.size());
	ask.lpstrTitle = L"Choose a crash log";
	ask.lpstrFilter = L"Crash logs (*.log, *.txt)\0*.log;*.txt\0All files\0*.*\0";
	ask.lpstrInitialDir = folder.c_str();
	ask.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY;
	return GetOpenFileNameW(&ask) ? File(path.c_str()) : File();
}

// Waits for the game to end -> the crash log it left, or "".
static File watch(DWORD a_process, const File& a_folder)
{
	const auto start = std::filesystem::file_time_type::clock::now();
	const auto game = OpenProcess(SYNCHRONIZE, FALSE, a_process);
	if (!game) {
		return {};
	}
	WaitForSingleObject(game, INFINITE);
	CloseHandle(game);
	const auto      log = newest(a_folder);
	std::error_code failed;
	return !log.empty() && std::filesystem::last_write_time(log, failed) >= start ? log : File();
}

// Writes the page beside the log and opens it -> what to tell the player when there is none.
static string explain(const File& a_log)
{
	try {
		auto page = a_log;
		page.replace_extension(".html");
		if (std::filesystem::exists(page) && !has(log_text(page), "<title>Skyrim crash explained")) {
			return "The page goes beside the log as " + utf8(page.filename()) + ", but another file has that name. Move it away first.";
		}
		const auto said = explain_file(a_log, page, module_folder() / "LEANCrashHelper.data");
		if (said.size() == 1) {  // only the reason why there is nothing to explain
			return said[0];
		}
		add_history(page, a_log);
		ShellExecuteW(nullptr, L"open", page.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
		return "";
	} catch (const std::exception& error) {
		return string("This file could not be explained: ") + error.what() + ".";
	}
}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int)
{
	int        count = 0;
	const auto args = CommandLineToArgvW(GetCommandLineW(), &count);
	if (count == 4 && std::wstring_view(args[1]) == L"--watch") {
		if (const auto log = watch(wcstoul(args[2], nullptr, 10), args[3]); !log.empty()) {
			explain(log);
		}
		return 0;
	}
	const auto log = count > 1 ? std::filesystem::absolute(args[1]) : pick();
	const auto said = log.empty() ? "" : explain(log);
	if (!said.empty()) {
		const auto text = said + "\n\n" + utf8(log);
		MessageBoxW(nullptr, File(std::u8string(text.begin(), text.end())).c_str(), L"LEANCrashHelper", MB_ICONWARNING);
	}
	return 0;
}
