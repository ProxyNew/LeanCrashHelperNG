// CrashExplain Hooks' SKSE entry: sets up the scan (Hooks.cpp) and adds its crash handler once every plugin has loaded
#include "Hooks.h"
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

	// Documents\My Games\<game>\SKSE, where Crash Logger writes
	const auto dir = logger::log_directory();
	if (!dir) {
		return false;
	}
	hooks::Setup((*dir / L"CrashExplain-hooks.txt").c_str());
	return SKSE::GetMessagingInterface()->RegisterListener(MessageHandler);
}
