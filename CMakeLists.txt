cmake_minimum_required(VERSION 3.16)
project(SecureFileShare CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

find_package(Threads REQUIRED)
find_library(SOCI_CORE soci_core REQUIRED)
find_library(SOCI_SQLITE soci_sqlite3 REQUIRED)

include_directories(${CMAKE_SOURCE_DIR}/libs ${CMAKE_SOURCE_DIR}/common)

add_executable(fileshare_server server/server.cpp)
target_link_libraries(fileshare_server ${SOCI_CORE} ${SOCI_SQLITE} Threads::Threads)

add_executable(fileshare_client client/client.cpp)
target_link_libraries(fileshare_client Threads::Threads)
