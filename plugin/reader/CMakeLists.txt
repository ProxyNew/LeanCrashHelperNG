# The reader, LeanCrashHelperNG.exe: turns a crash log into a page. The plugin starts it with the game, a player starts it for an old log.
# It needs no CommonLib, so ../../tests builds this folder alone
find_package(PCRE2 CONFIG REQUIRED COMPONENTS 8BIT)
find_package(LibLZMA REQUIRED)

add_library(
	reader
	STATIC
		Crash.cpp
		Data.cpp
		Explain.cpp
		Fault.cpp
		History.cpp
		Memory.cpp
		Names.cpp
		Narrate.cpp
		Page.cpp
		Place.cpp
		Suspects.cpp
		Text.cpp
		Words.cpp
)
target_compile_features(reader PUBLIC cxx_std_23)
target_compile_definitions(reader PUBLIC UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
target_compile_options(reader PUBLIC /utf-8 /permissive- /Zc:preprocessor)
target_include_directories(reader PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(reader PUBLIC PCRE2::8BIT LibLZMA::LibLZMA)

add_executable(LeanCrashHelperNGReader WIN32 main.cpp)
set_target_properties(
	LeanCrashHelperNGReader
	PROPERTIES
		OUTPUT_NAME LeanCrashHelperNG
		PDB_NAME LeanCrashHelperNGReader
		RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}
)
target_link_libraries(LeanCrashHelperNGReader PRIVATE reader comdlg32 ole32 shell32)
