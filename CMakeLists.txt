cmake_minimum_required(VERSION 3.16)
project(VulnRipple LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
    add_compile_options(/utf-8 /EHsc /W3)
endif()

add_compile_definitions(
    NOMINMAX
    WIN32_LEAN_AND_MEAN
    _CRT_SECURE_NO_WARNINGS
    _WIN32_WINNT=0x0A00
)

# Locate MySQL 9.6 C API
set(MYSQL_ROOT "C:/Program Files/MySQL/MySQL Server 9.6" CACHE PATH "MySQL installation directory")
set(MYSQL_INCLUDE_DIR "${MYSQL_ROOT}/include" CACHE PATH "MySQL include directory")
set(MYSQL_LIB_DIR "${MYSQL_ROOT}/lib" CACHE PATH "MySQL library directory")
set(MYSQL_LIBRARY "${MYSQL_LIB_DIR}/libmysql.lib" CACHE FILEPATH "Path to libmysql.lib")
set(MYSQL_DLL "${MYSQL_LIB_DIR}/libmysql.dll" CACHE FILEPATH "Path to libmysql.dll")

if(NOT EXISTS "${MYSQL_INCLUDE_DIR}/mysql.h")
    message(FATAL_ERROR "MySQL headers not found at: ${MYSQL_INCLUDE_DIR}")
endif()
if(NOT EXISTS "${MYSQL_LIBRARY}")
    message(FATAL_ERROR "MySQL import library not found at: ${MYSQL_LIBRARY}")
endif()
if(NOT EXISTS "${MYSQL_DLL}")
    message(WARNING "MySQL runtime DLL not found at: ${MYSQL_DLL}")
endif()

message(STATUS "Found MySQL include: ${MYSQL_INCLUDE_DIR}")
message(STATUS "Found MySQL library: ${MYSQL_LIBRARY}")
message(STATUS "Found MySQL DLL: ${MYSQL_DLL}")

include_directories(
    "${CMAKE_SOURCE_DIR}/backend/third_party"
    "${CMAKE_SOURCE_DIR}/backend/src"
    "${MYSQL_INCLUDE_DIR}"
)

# System libraries required for cpp-httplib and WinHTTP OSV client
set(VULNRIPPLE_SYS_LIBS ws2_32 winhttp)

enable_testing()

# Helper macro to copy libmysql.dll (and MySQL 9.6 OpenSSL sibling DLLs) next to compiled executables on Windows
function(vulnripple_copy_mysql_dll target_name)
    if(WIN32 AND EXISTS "${MYSQL_DLL}")
        add_custom_command(TARGET ${target_name} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${MYSQL_DLL}"
                "$<TARGET_FILE_DIR:${target_name}>/libmysql.dll"
            COMMENT "Copying libmysql.dll to $<TARGET_FILE_DIR:${target_name}>"
        )
        foreach(_ssl_dll libssl-3-x64.dll libcrypto-3-x64.dll)
            if(EXISTS "${MYSQL_ROOT}/bin/${_ssl_dll}")
                add_custom_command(TARGET ${target_name} POST_BUILD
                    COMMAND ${CMAKE_COMMAND} -E copy_if_different
                        "${MYSQL_ROOT}/bin/${_ssl_dll}"
                        "$<TARGET_FILE_DIR:${target_name}>/${_ssl_dll}"
                    COMMENT "Copying ${_ssl_dll} to $<TARGET_FILE_DIR:${target_name}>"
                )
            endif()
        endforeach()
    endif()
endfunction()

# Task 2: Handwritten C/C++ Core Graph Engine
add_library(graph_engine STATIC
    backend/src/graph_engine.cpp
    backend/src/graph_engine.h
)

add_executable(test_graph_engine
    backend/tests/test_graph_engine.cpp
)
target_link_libraries(test_graph_engine PRIVATE graph_engine)
add_test(NAME test_graph_engine COMMAND test_graph_engine)

# Task 3: Multi-format SBOM/lockfile parser and SHA-256 auth utility
add_library(sbom_parser STATIC
    backend/src/sbom_parser.cpp
    backend/src/sbom_parser.h
    backend/src/auth_util.h
)

# Task 4: WinHTTP OSV.dev batch vulnerability matcher and CVSS v3 vector parser
add_library(osv_client STATIC
    backend/src/osv_client.cpp
    backend/src/osv_client.h
)
target_link_libraries(osv_client PUBLIC winhttp)

add_executable(test_sbom_and_osv
    backend/tests/test_sbom_and_osv.cpp
)
target_link_libraries(test_sbom_and_osv PRIVATE sbom_parser osv_client)
add_test(NAME test_sbom_and_osv COMMAND test_sbom_and_osv)

# Task 5: MySQL persistence layer and memory graph sync
add_library(db_manager STATIC
    backend/src/db_manager.cpp
    backend/src/db_manager.h
)
target_link_libraries(db_manager PUBLIC graph_engine sbom_parser osv_client "${MYSQL_LIBRARY}")

# Task 6: RESTful API server and main executable
add_library(api_server STATIC
    backend/src/api_server.cpp
    backend/src/api_server.h
)
target_link_libraries(api_server PUBLIC db_manager ws2_32)

add_executable(test_db_and_api
    backend/tests/test_db_and_api.cpp
)
target_link_libraries(test_db_and_api PRIVATE api_server db_manager "${MYSQL_LIBRARY}")
vulnripple_copy_mysql_dll(test_db_and_api)
add_test(NAME test_db_and_api COMMAND test_db_and_api)

add_executable(vuln_ripple
    backend/src/main.cpp
)
target_link_libraries(vuln_ripple PRIVATE api_server)
vulnripple_copy_mysql_dll(vuln_ripple)
