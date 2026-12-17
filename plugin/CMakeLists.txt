cmake_minimum_required(VERSION 3.22)

if (EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/local-env.cmake)
	include(${CMAKE_CURRENT_SOURCE_DIR}/local-env.cmake)
else ()
	message(
			FATAL_ERROR
			"local-env.cmake not found. This holds the paths of your local build setup. See `local-env-TEMPLATE.cmake` for details"
	)
endif ()

# Presets without a toolchain file (Windows) use the vcpkg from local-env.cmake. Must be set before project()
if (NOT DEFINED CMAKE_TOOLCHAIN_FILE AND DEFINED ENV{VCPKG_ROOT})
	file(TO_CMAKE_PATH "$ENV{VCPKG_ROOT}/scripts/buildsystems/vcpkg.cmake" _vcpkg_toolchain)
	set(CMAKE_TOOLCHAIN_FILE "${_vcpkg_toolchain}" CACHE FILEPATH "")
endif ()


# -------------- Project Setup -----------------------

if (ENABLE_SKYRIM_VR)
	set(NAME "CrashExplainHooksVR")
else()
	set(NAME "CrashExplainHooks")
endif ()
set(AUTHOR "ProxyNew")
set(VERSION 0.2.0)

project(
	${NAME}
	VERSION ${VERSION}
	LANGUAGES C CXX
)

configure_file(
	${CMAKE_CURRENT_SOURCE_DIR}/cmake/Version.h.in
	${CMAKE_CURRENT_BINARY_DIR}/include/Version.h
	@ONLY
)

configure_file(
	${CMAKE_CURRENT_SOURCE_DIR}/cmake/version.rc.in
	${CMAKE_CURRENT_BINARY_DIR}/version.rc
	@ONLY
)

# ---- Include guards ----

if("${PROJECT_SOURCE_DIR}" STREQUAL "${PROJECT_BINARY_DIR}")
	message(FATAL_ERROR "in-source builds are not allowed")
endif()

# ---- Dependencies ----

set(CommonLibName "CommonLibSSE")

if (DEFINED CLIB_PATH AND NOT ${CLIB_PATH} STREQUAL "" AND IS_DIRECTORY ${CLIB_PATH})
	add_subdirectory(${CLIB_PATH} ${CommonLibName} EXCLUDE_FROM_ALL)
else ()
	message(
			FATAL_ERROR
			"Variable CLIB_PATH is not found. Value is ${CLIB_PATH}"
	)
endif()

# The /W4 /WX in CMAKE_CXX_FLAGS (presets) reaches every target, including CLIB and commonlib-shared. Those are third-party code (and warn in their own
# headers), so keep warnings-as-errors for this project's targets only
foreach(_third_party_target ${CommonLibName} commonlib-shared)
	if (TARGET ${_third_party_target})
		get_target_property(_is_imported ${_third_party_target} IMPORTED)
		if (NOT _is_imported)
			target_compile_options(${_third_party_target} PRIVATE /WX-)
		endif()
	endif()
endforeach()

# Zydis 4.1.0 (MIT, extern/zydis), the amalgamated decoder. C code, outside the presets' C++ flags
add_library(zydis OBJECT extern/zydis/Zydis.c)
target_compile_definitions(zydis PUBLIC ZYDIS_STATIC_BUILD)
target_include_directories(zydis SYSTEM PUBLIC extern/zydis)

# ---- Add source files ----

include(cmake/headerlist.cmake)
include(cmake/sourcelist.cmake)

source_group(
	TREE
		${CMAKE_CURRENT_SOURCE_DIR}
	FILES
		${headers}
		${sources}
)

# ---- Create DLL ----

add_library(
	${PROJECT_NAME}
	SHARED
	${headers}
	${sources}
	${CMAKE_CURRENT_BINARY_DIR}/include/Version.h
	${CMAKE_CURRENT_BINARY_DIR}/version.rc
	.clang-format
)

target_compile_features(
	${PROJECT_NAME}
	PRIVATE
		cxx_std_23
)

target_compile_definitions(
	${PROJECT_NAME}
	PRIVATE
		_UNICODE
)

target_include_directories(
	${PROJECT_NAME}
	PRIVATE
		${CMAKE_CURRENT_BINARY_DIR}/include
		${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_link_libraries(
	${PROJECT_NAME}
	PRIVATE
		${CommonLibName}::${CommonLibName}
		zydis
)

target_precompile_headers(
	${PROJECT_NAME}
	PRIVATE
		src/PCH.h
)

if (MSVC)
	target_compile_options(
		${PROJECT_NAME}
		PRIVATE
			/sdl	# Enable Additional Security Checks
			/utf-8	# Set Source and Executable character sets to UTF-8
			/Zi	# Debug Information Format

			/permissive-	# Standards conformance

			/Zc:alignedNew	# C++17 over-aligned allocation
			/Zc:auto	# Deduce Variable Type
			/Zc:char8_t
			/Zc:__cplusplus	# Enable updated __cplusplus macro
			/Zc:externC
			/Zc:externConstexpr	# Enable extern constexpr variables
			/Zc:forScope	# Force Conformance in for Loop Scope
			/Zc:hiddenFriend
			/Zc:implicitNoexcept	# Implicit Exception Specifiers
			/Zc:lambda
			/Zc:noexceptTypes	# C++17 noexcept rules
			/Zc:preprocessor	# Enable preprocessor conformance mode
			/Zc:referenceBinding	# Enforce reference binding rules
			/Zc:rvalueCast	# Enforce type conversion rules
			/Zc:sizedDealloc	# Enable Global Sized Deallocation Functions
			/Zc:strictStrings	# Disable string literal type conversion
			/Zc:ternary	# Enforce conditional operator rules
			/Zc:threadSafeInit	# Thread-safe Local Static Initialization
			/Zc:tlsGuards
			/Zc:trigraphs	# Trigraphs Substitution
			/Zc:wchar_t	# wchar_t Is Native Type

			/external:anglebrackets
			/external:W0

			/W4	# Warning level
			/WX # Warning level (warnings are errors)

			"$<$<CONFIG:DEBUG>:>"
			"$<$<CONFIG:RELEASE>:/Zc:inline;/JMC-;/Ob3>"
	)

	target_link_options(
		${PROJECT_NAME}
		PRIVATE
			/WX	# Treat Linker Warnings as Errors

			"$<$<CONFIG:DEBUG>:/INCREMENTAL;/OPT:NOREF;/OPT:NOICF>"
			"$<$<OR:$<CONFIG:RELEASE>,$<CONFIG:RELWITHDEBINFO>,$<CONFIG:MINSIZEREL>>:/INCREMENTAL:NO;/OPT:REF;/OPT:ICF;/DEBUG:FULL>"
	)

	# fix a warning with /Ob2 being overridden with /Ob3
	string(REPLACE "/Ob2" "/Ob3" CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE}")

endif ()

# ---- The offline test ----

# HookTest.exe stands in for the game (no CommonLib, no SKSE): it hooks two of its own functions the way plugins do, crashes inside them and checks the
# report names both. Run it from the build folder
add_executable(HookTest tests/HookTest.cpp src/Hooks.cpp src/Snapshot.cpp)
target_link_libraries(HookTest PRIVATE zydis)
# Patches its own functions by address, so no incremental-link jump stubs in between
target_link_options(HookTest PRIVATE /INCREMENTAL:NO)

# ---- Bundle the mod ----

# Lays the DLL and PDB out the way the mod is installed, and zips it:
#   <build dir>/bundle/<BUNDLE_NAME>/SKSE/Plugins/<NAME>.dll and .pdb
#   <build dir>/../<BUNDLE_NAME>.zip  (`build/` with the presets, shared by every preset: the last build of a version and variant overwrites the zip)
# BUNDLE_NAME holds the mod name and version, e.g. `CrashExplain Hooks 0.1.0`
if (ENABLE_SKYRIM_VR)
	set(BUNDLE_NAME "CrashExplain Hooks VR ${PROJECT_VERSION}")
else ()
	set(BUNDLE_NAME "CrashExplain Hooks ${PROJECT_VERSION}")
endif ()

cmake_path(SET BUNDLE_ZIP NORMALIZE "${CMAKE_CURRENT_BINARY_DIR}/../${BUNDLE_NAME}.zip")

set(
	BUNDLE_COMMAND
		${CMAKE_COMMAND}
			"-DBUNDLE_DIR=${CMAKE_CURRENT_BINARY_DIR}/bundle/${BUNDLE_NAME}"
			"-DBUNDLE_ZIP=${BUNDLE_ZIP}"
			"-DPLUGIN_DLL=$<TARGET_FILE:${PROJECT_NAME}>"
			"-DPLUGIN_PDB=$<TARGET_PDB_FILE:${PROJECT_NAME}>"
			-P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/bundle.cmake"
)

add_custom_command(
	TARGET ${PROJECT_NAME}
	POST_BUILD
	COMMAND ${BUNDLE_COMMAND}
	VERBATIM
)

# Runs on every full build, after the plugin. A POST_BUILD step only runs when the plugin relinks, so on its own it would not restore a deleted bundle
add_custom_target(
	${PROJECT_NAME}Bundle
	ALL
	COMMAND ${BUNDLE_COMMAND}
	VERBATIM
)
add_dependencies(${PROJECT_NAME}Bundle ${PROJECT_NAME})
