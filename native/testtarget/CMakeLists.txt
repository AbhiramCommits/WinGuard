cmake_minimum_required(VERSION 3.20)
project(winguard_testtarget LANGUAGES CXX)

# A small program that tampers only with itself (or with its own second copy), and a DLL
# that does nothing. Used to check the agent on real Windows.
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded")

add_executable(game game.cpp)
add_library(harmless SHARED harmless.cpp)
target_compile_definitions(game PRIVATE UNICODE _UNICODE NOMINMAX)
set_target_properties(game harmless PROPERTIES RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_BINARY_DIR}/bin")
