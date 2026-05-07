cmake_minimum_required(VERSION 3.16)

project(dns_packet_inspector LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(dns-packet-inspector
    src/dns_packet_inspector.cpp
)

if(WIN32)
    target_compile_definitions(dns-packet-inspector PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
    target_link_libraries(dns-packet-inspector PRIVATE ws2_32)
endif()
