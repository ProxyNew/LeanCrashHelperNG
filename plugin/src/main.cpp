// LEANCrashHelper's SKSE entry: sets up the scan (Hooks.cpp) and adds its crash handler once every plugin has loaded
#include "Snapshot.h"
#include "Version.h"

void MessageHandler(SKSE::MessagingInterface::Message* a_message)
{
	// After every plugin's own setup, so this handler runs before theirs (Crash Logger's)
	if (a_message->type == SKSE::MessagingInterface::kPostPostLoad) {
		AddVectoredExceptionHandler(1, &hooks::OnException);
	}
}

// The folder LEANCrashHelper.ini names, or nothing. Read here because GetPrivateProfileString does not know UTF-8.
std::filesystem::path Folder()
{
	constexpr std::string_view key = "Folder";
	std::ifstream              in("Data/SKSE/Plugins/LEANCrashHelper.ini");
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

SKSEPluginInfo(
		.Version = { Project::Version::MAJOR, Project::Version::MINOR, Project::Version::PATCH },
	.Name = Project::NAME,
	.Author = Project::AUTHOR,
	.SupportEmail = "N/A",
	.StructCompatibility = SKSE::StructCompatibility::Independent, )

	SKSEPluginLoad(const SKSE::LoadInterface* a_skse)
{
	SKSE::Init(a_skse, { .log = false });

	// Where Crash Logger writes: Documents\My Games\<game>\SKSE, or the folder the player set for both
	auto            dir = logger::log_directory();
	std::error_code error;
	if (const auto set = Folder(); std::filesystem::is_directory(set, error)) {
		dir = set;
	}
	if (!dir) {
		return false;
	}
	hooks::Setup((*dir / L"LEANCrashHelper-hooks.txt").c_str());
	snapshot::Setup((*dir / L"LEANCrashHelper-memory.bin").c_str());
	return SKSE::GetMessagingInterface()->RegisterListener(MessageHandler);
}
