cmake_minimum_required(VERSION 3.16)
project(vuln_ripple LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(vuln_ripple_graph src/graph.cpp)
target_include_directories(vuln_ripple_graph PUBLIC include)

add_executable(vuln-ripple src/main.cpp)
target_link_libraries(vuln-ripple PRIVATE vuln_ripple_graph)

include(CTest)
if(BUILD_TESTING)
    add_executable(graph_tests tests/graph_tests.cpp)
    target_link_libraries(graph_tests PRIVATE vuln_ripple_graph)
    add_test(NAME graph_tests COMMAND graph_tests)
endif()
