# Lays the mod out the way it is installed, then zips it. Run as a script from the build (`cmake -P`), see the "Bundle the mod" section of CMakeLists.txt
#
# Inputs (-D):
#   BUNDLE_DIR         folder to fill, recreated from scratch every run
#   BUNDLE_ZIP         zip to write
#   PLUGIN_DLL         the built plugin
#   PLUGIN_PDB         its PDB. Skipped when empty (toolchains without a PDB)

foreach (_required BUNDLE_DIR BUNDLE_ZIP PLUGIN_DLL)
	if ("${${_required}}" STREQUAL "")
		message(FATAL_ERROR "bundle.cmake: ${_required} is not set")
	endif ()
endforeach ()

file(REMOVE_RECURSE "${BUNDLE_DIR}")
file(COPY "${PLUGIN_DLL}" "${CMAKE_CURRENT_LIST_DIR}/../LEANCrashHelper.ini" DESTINATION "${BUNDLE_DIR}/SKSE/Plugins")
if (NOT "${PLUGIN_PDB}" STREQUAL "")
	file(COPY "${PLUGIN_PDB}" DESTINATION "${BUNDLE_DIR}/SKSE/Plugins")
endif ()

# `SKSE` sits at the archive root (what mod managers expect). Running from the bundle folder keeps the archive paths relative
execute_process(
	COMMAND ${CMAKE_COMMAND} -E tar cf "${BUNDLE_ZIP}" --format=zip -- SKSE
	WORKING_DIRECTORY "${BUNDLE_DIR}"
	COMMAND_ERROR_IS_FATAL ANY
)
message(STATUS "Bundled ${BUNDLE_DIR} -> ${BUNDLE_ZIP}")
