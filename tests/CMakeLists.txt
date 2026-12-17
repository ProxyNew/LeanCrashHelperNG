# The tests: the reader on made-up crash logs, and the plugin's crash handler on a program that stands in for the game.
# They need no CommonLib and no game
cmake_minimum_required(VERSION 3.22)
project(LeanCrashHelperNGTests LANGUAGES CXX)

set(PLUGIN ${CMAKE_CURRENT_SOURCE_DIR}/../plugin)
add_subdirectory(${PLUGIN}/reader reader)

add_executable(Explain Explain.cpp)
target_link_libraries(Explain PRIVATE reader)

find_package(zydis CONFIG REQUIRED)
add_executable(HookTest HookTest.cpp ${PLUGIN}/src/Hooks.cpp ${PLUGIN}/src/Snapshot.cpp)
target_compile_features(HookTest PRIVATE cxx_std_23)
target_compile_definitions(HookTest PRIVATE UNICODE _UNICODE PLUGIN_VERSION="test")
target_include_directories(HookTest PRIVATE ${PLUGIN}/src)
target_link_libraries(HookTest PRIVATE Zydis::Zydis)
target_link_options(HookTest PRIVATE /INCREMENTAL:NO)  # it patches its own functions by address: no jump stubs in between

enable_testing()
find_package(Python3 REQUIRED COMPONENTS Interpreter)
add_test(NAME hooks COMMAND HookTest)
add_test(NAME hooks_chained COMMAND HookTest chained)
set_tests_properties(hooks_chained PROPERTIES DEPENDS hooks RUN_SERIAL TRUE)  # both write the same files
add_test(NAME reader COMMAND Python3::Interpreter -I ${CMAKE_CURRENT_SOURCE_DIR}/test_reader.py $<TARGET_FILE_DIR:Explain>)
