cmake_minimum_required(VERSION 3.22.1)
project("tamperaudit_native" LANGUAGES CXX)

add_library(tamperaudit_native SHARED
    native_audit.cpp
)

set_target_properties(tamperaudit_native PROPERTIES
    CXX_STANDARD 17
    CXX_STANDARD_REQUIRED ON
)

find_library(log-lib log)

target_link_libraries(tamperaudit_native
    ${log-lib}
    dl
)
