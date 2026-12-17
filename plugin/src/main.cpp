// CrashExplain Hooks' SKSE entry: sets up the scan (Hooks.cpp) and adds its crash handler once every plugin has loaded
#include "Snapshot.h"
#include "Version.h"

void MessageHandler(SKSE::MessagingInterface::Message* a_message)
{
	// After every plugin's own setup, so this handler runs before theirs (Crash Logger's)
	if (a_message->type == SKSE::MessagingInterface::kPostPostLoad) {
		AddVectoredExceptionHandler(1, &hooks::OnException);
	}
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

	// Where Crash Logger writes: the folder its ini names, else Documents\My Games\<game>\SKSE
	auto          dir = logger::log_directory();
	wchar_t       set[MAX_PATH]{};
	std::error_code error;
	GetPrivateProfileStringW(L"Debug", L"Crashlog Directory", L"", set, MAX_PATH, (std::filesystem::current_path(error) / L"Data/SKSE/Plugins/CrashLogger.ini").c_str());
	if (*set && std::filesystem::is_directory(set, error)) {
		dir = set;
	}
	if (!dir) {
		return false;
	}
	hooks::Setup((*dir / L"CrashExplain-hooks.txt").c_str());
	snapshot::Setup((*dir / L"CrashExplain-memory.bin").c_str());
	return SKSE::GetMessagingInterface()->RegisterListener(MessageHandler);
}
