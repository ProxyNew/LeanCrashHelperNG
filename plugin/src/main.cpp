// LeanCrashHelperNG's SKSE entry: sets up the scan (Hooks.cpp) and adds its crash handler once every plugin has loaded
#include "Snapshot.h"
#include "Version.h"

void MessageHandler(SKSE::MessagingInterface::Message* a_message)
{
	// After every plugin's own setup and as the last handler, so it runs after Crash Logger's
	if (a_message->type == SKSE::MessagingInterface::kPostPostLoad) {
		AddVectoredExceptionHandler(0, &hooks::OnException);
	}
}

// What LeanCrashHelperNG.ini sets for a key, or nothing. Read here because GetPrivateProfileString does not know UTF-8.
std::wstring Setting(std::string_view key)
{
	std::ifstream              in("Data/SKSE/Plugins/LeanCrashHelperNG.ini");
	for (std::string line; std::getline(in, line);) {
		const size_t equals = line.find('='), from = line.find_first_not_of(" \t\r", equals + 1), last = line.find_last_not_of(" \t\r");
		if (line.starts_with(key) && equals != line.npos && from != line.npos) {
			wchar_t   wide[MAX_PATH];
			const int n = MultiByteToWideChar(CP_UTF8, 0, line.data() + from, static_cast<int>(last + 1 - from), wide, MAX_PATH);
			return std::wstring(wide, n);
		}
	}
	return {};
}

// Starts the reader beside this plugin. It waits, hidden, for the game to end, and opens a page when there is a new crash log.
// Started here and not at the crash, so nothing more runs in a crashed game and crashes no handler sees are covered too.
void StartReader(const std::filesystem::path& a_logs)
{
	std::error_code error;
	const auto      reader = std::filesystem::absolute("Data/SKSE/Plugins/LeanCrashHelperNG/LeanCrashHelperNG.exe", error);
	if (!std::filesystem::exists(reader, error)) {
		return;
	}
	// The "." keeps a folder's last backslash from escaping the quote
	auto command = std::format(LR"("{}" --watch {} "{}")", reader.wstring(), GetCurrentProcessId(), (a_logs / L".").wstring());
	STARTUPINFOW        startup{ .cb = sizeof(startup) };
	PROCESS_INFORMATION process{};
	if (CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process)) {
		CloseHandle(process.hThread);
		CloseHandle(process.hProcess);
	}
}

SKSEPluginInfo(
		.Version = { Project::Version::MAJOR, Project::Version::MINOR, Project::Version::PATCH },
	.Name = Project::NAME,
	.Author = Project::AUTHOR,
	.SupportEmail = "N/A",
	.StructCompatibility = SKSE::StructCompatibility::Independent,
	// the plugin uses no game address; CommonLib's default makes SKSE refuse it where Address Library is missing
	.RuntimeCompatibility = SKSE::VersionIndependence::SignatureScanning)

	SKSEPluginLoad(const SKSE::LoadInterface* a_skse)
{
	SKSE::Init(a_skse, { .log = false });

	// Where Crash Logger writes: Documents\My Games\<game>\SKSE, or the folder the player set for both
	auto            dir = logger::log_directory();
	std::error_code error;
	if (const std::filesystem::path set = Setting("Folder"); std::filesystem::is_directory(set, error)) {
		dir = set;
	}
	if (!dir) {
		return true;  // nowhere to write: do nothing, rather than have SKSE report a failed plugin
	}
	hooks::Setup((*dir / L"LeanCrashHelperNG-hooks.txt").c_str());
	snapshot::Setup((*dir / L"LeanCrashHelperNG-memory.bin").c_str());
	if (Setting("OpenPage") != L"no") {
		StartReader(*dir);
	}
	return SKSE::GetMessagingInterface()->RegisterListener(MessageHandler);
}
