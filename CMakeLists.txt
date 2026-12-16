cmake_minimum_required(VERSION 3.22)
project(sig_engine LANGUAGES CXX)

if(POLICY CMP0091)
    cmake_policy(SET CMP0091 NEW)
endif()
if(NOT DEFINED CMAKE_MSVC_RUNTIME_LIBRARY)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

add_library(sig_engine STATIC
    src/sig_engine.cpp
    src/sig_resilience.cpp
)
target_compile_features(sig_engine PUBLIC cxx_std_20)
if(MSVC)
    target_compile_options(sig_engine
        PUBLIC
            /fp:precise
        PRIVATE
            /nologo
            $<$<CONFIG:Release>:/O2>
            /W4
            /wd4324
            /utf-8
            /EHsc
    )
endif()
target_include_directories(sig_engine PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
