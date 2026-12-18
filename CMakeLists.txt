cmake_minimum_required(VERSION 4.2)
project(xendiza)

set(CMAKE_CXX_STANDARD 20)

option(XENDIZA_BENCH_WITH_CAPSTONE "Build benchmark with Capstone comparison" OFF)
option(XENDIZA_BENCH_WITH_ZYDIS "Build benchmark with Zydis comparison" OFF)
option(XENDIZA_ENABLE_LTO "Enable interprocedural optimization for xendiza and its consumers" OFF)
option(XENDIZA_BUILD_ZYDIS_AUDIT "Build the opt-in Zydis decode-coverage audit" OFF)
set(XENDIZA_ZYDIS_SOURCE_DIR "" CACHE PATH
    "Pinned Zydis v4.1.1 git checkout (with dependencies/zycore) for the coverage audit")
set(XENDIZA_ZYDIS_RULES "" CACHE FILEPATH
    "Reviewed portable zydis-rules-v2.jsonl export for descriptor CTests")

if(XENDIZA_ENABLE_LTO)
    include(CheckIPOSupported)
    check_ipo_supported(RESULT XENDIZA_IPO_SUPPORTED OUTPUT XENDIZA_IPO_ERROR LANGUAGES CXX)
    if(NOT XENDIZA_IPO_SUPPORTED)
        message(FATAL_ERROR "XENDIZA_ENABLE_LTO requested but IPO/LTO is unavailable: ${XENDIZA_IPO_ERROR}")
    endif()
    # Set this before creating any targets so the static library and the
    # benchmark consumer are both built with compatible IPO/LTO settings.
    set(CMAKE_INTERPROCEDURAL_OPTIMIZATION TRUE)
endif()

add_library(xendiza STATIC
    src/xendiza.cpp
    src/xendiza_x64.cpp
    src/xendiza_x86.cpp
    src/vex.cpp
    src/vex_decode.cpp
    src/simd_decode.cpp
)

target_include_directories(xendiza
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
)

# gsl::span appears in the public headers, so consumers inherit the dependency.
find_package(Microsoft.GSL CONFIG REQUIRED)
target_link_libraries(xendiza PUBLIC Microsoft.GSL::GSL)

if(MSVC)
    target_compile_options(xendiza PRIVATE /Zc:preprocessor)
    # The compile-time VEX variant expansion evaluates a few million constexpr
    # steps; raise the MSVC step budget so the table generation stays constexpr.
    target_compile_options(xendiza PRIVATE /constexpr:steps209715200)
endif()

# Tests
enable_testing()

find_package(GTest CONFIG REQUIRED)

# GTest from vcpkg's x64-windows triplet is a shared library, so every test
# executable needs gtest.dll / gtest_main.dll next to it before it can start.
# Run this as a POST_BUILD step *before* gtest_discover_tests() registers its own
# POST_BUILD discovery command: discovery launches the freshly linked executable
# to enumerate test names, which fails (and pops a "DLL not found" dialog) when
# the runtime DLLs are missing. Copying first keeps both build-time discovery
# and a plain double-click on the .exe working.
function(xendiza_copy_gtest_runtime_dlls target)
    if(NOT WIN32)
        return()
    endif()
    get_target_property(_gtest_type GTest::gtest TYPE)
    if(NOT _gtest_type MATCHES "^(SHARED|MODULE)_LIBRARY$")
        return()
    endif()
    add_custom_command(TARGET ${target} POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "$<TARGET_FILE:GTest::gtest>"
            "$<TARGET_FILE:GTest::gtest_main>"
            "$<TARGET_FILE_DIR:${target}>"
        COMMENT "Copying GTest runtime DLLs next to ${target}"
        VERBATIM
    )
endfunction()

add_executable(xendiza_tests
    test/test_basic_instructions.cpp
    test/test_x86_basic.cpp
    test/test_2byte_opcodes.cpp
    test/test_x86_2byte_opcodes.cpp
    test/test_opcode_extensions.cpp
    test/test_x87_opcodes.cpp
    test/test_public_api.cpp
    test/test_no_operands.cpp
    test/test_system_opcodes.cpp
    test/test_x86_opcode_extensions.cpp
    test/test_x86_x87_opcodes.cpp
    test/test_x86_prefixes.cpp
    test/test_x86_addr16.cpp
    test/test_x64_prefixes.cpp
    test/test_sse_m1.cpp
    test/test_sse_m2.cpp
    test/test_sse_m3.cpp
    test/test_sse_m4.cpp
    test/test_x86_x64_0f38_0f3a.cpp
    test/test_perf_regression.cpp
    test/test_perf_avx_a0.cpp
    test/test_perf_avx_a1.cpp
    test/test_perf_avx_a2a.cpp
    test/test_perf_avx_a2b.cpp
    test/test_perf_avx_a3.cpp
    test/test_abi_baseline.cpp
    test/test_decode_result_token.cpp
    test/test_vex_avx_a0.cpp
    test/test_vex_avx_a1.cpp
    test/test_vex_avx_a2a.cpp
    test/test_vex_avx_a2b.cpp
    test/test_vex_avx_a3.cpp
    test/test_vex_avx_forms.cpp
    test/test_vex_direct_dispatch.cpp
    test/test_vex_variant_decode.cpp
)

target_link_libraries(xendiza_tests PRIVATE xendiza GTest::gtest GTest::gtest_main)

if(MSVC)
    target_compile_options(xendiza_tests PRIVATE /Zc:preprocessor)
endif()

xendiza_copy_gtest_runtime_dlls(xendiza_tests)

include(GoogleTest)
gtest_discover_tests(xendiza_tests)

# Public result-token tests: a real C translation unit proves the C header
# compiles under the C compiler, and compile probes prove the IID factory
# rejects over-wide identities instead of truncating them.
add_executable(xendiza_c_client test/test_c_client.c)
set_target_properties(xendiza_c_client PROPERTIES
    C_STANDARD 11
    C_STANDARD_REQUIRED ON)
target_link_libraries(xendiza_c_client PRIVATE xendiza)
add_test(NAME xendiza_c_client COMMAND xendiza_c_client)

get_target_property(_xendiza_gsl_include_dirs Microsoft.GSL::GSL INTERFACE_INCLUDE_DIRECTORIES)
set(_xendiza_token_include_dirs "${CMAKE_CURRENT_SOURCE_DIR}/include")
if(_xendiza_gsl_include_dirs)
    list(APPEND _xendiza_token_include_dirs ${_xendiza_gsl_include_dirs})
endif()
# MSVC resolves its standard headers through the compiler-driver INCLUDE
# environment; ctest runs outside vcvars, so carry the implicit directories
# discovered at configure time into the probe command explicitly.
if(CMAKE_CXX_IMPLICIT_INCLUDE_DIRECTORIES)
    list(APPEND _xendiza_token_include_dirs ${CMAKE_CXX_IMPLICIT_INCLUDE_DIRECTORIES})
endif()
if(CMAKE_CXX_COMPILER_ID STREQUAL "MSVC" AND DEFINED ENV{INCLUDE})
    file(TO_CMAKE_PATH "$ENV{INCLUDE}" _xendiza_msvc_include_dirs)
    list(APPEND _xendiza_token_include_dirs ${_xendiza_msvc_include_dirs})
endif()
list(REMOVE_DUPLICATES _xendiza_token_include_dirs)

function(xendiza_add_token_compile_case name source expect)
    add_test(NAME ${name}
        COMMAND ${CMAKE_COMMAND}
            "-DCXX=${CMAKE_CXX_COMPILER}"
            "-DCXX_ID=${CMAKE_CXX_COMPILER_ID}"
            "-DINCLUDES=${_xendiza_token_include_dirs}"
            "-DOBJ=${CMAKE_CURRENT_BINARY_DIR}/${name}.obj"
            "-DSOURCE=${CMAKE_CURRENT_SOURCE_DIR}/test/compile_fail/${source}"
            "-DEXPECT=${expect}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/RunCompileFailTest.cmake")
endfunction()

xendiza_add_token_compile_case(xendiza_token_compile_pass_five_operands valid_five.cpp PASS)
xendiza_add_token_compile_case(xendiza_token_compile_fail_six_operands six_operands.cpp FAIL)
xendiza_add_token_compile_case(xendiza_token_compile_fail_overflowing_opcode overflowing_opcode.cpp FAIL)
xendiza_add_token_compile_case(xendiza_token_compile_fail_overflowing_operand overflowing_operand.cpp FAIL)
xendiza_add_token_compile_case(xendiza_token_compile_fail_invalid_operand invalid_active_operand.cpp FAIL)
xendiza_add_token_compile_case(xendiza_token_compile_fail_active_noopr active_noopr.cpp FAIL)
xendiza_add_token_compile_case(xendiza_token_compile_fail_invalid_opcode invalid_opcode.cpp FAIL)

# Expansion tests need raw descriptor access. Compile the implementation into
# this test-only target instead of retaining the source descriptors and test
# accessors in the production library and its benchmark consumers.
add_executable(xendiza_vex_variant_tests
    src/vex_decode.cpp
    test/test_vex_variant_expansion.cpp
    test/test_vex_variant_focused.cpp
)
target_compile_definitions(xendiza_vex_variant_tests PRIVATE XENDIZA_VEX_VARIANT_TEST_ACCESS=1)
target_include_directories(xendiza_vex_variant_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(xendiza_vex_variant_tests PRIVATE Microsoft.GSL::GSL GTest::gtest GTest::gtest_main)
if(MSVC)
    target_compile_options(xendiza_vex_variant_tests PRIVATE /Zc:preprocessor /constexpr:steps209715200)
endif()
xendiza_copy_gtest_runtime_dlls(xendiza_vex_variant_tests)
gtest_discover_tests(xendiza_vex_variant_tests)

# Example
add_executable(xendiza_example
    example/example.cpp
)

target_link_libraries(xendiza_example PRIVATE xendiza)

if(MSVC)
    target_compile_options(xendiza_example PRIVATE /Zc:preprocessor)
endif()

# Benchmark
add_executable(xendiza_bench
    bench/bench_disasm.cpp
)

target_link_libraries(xendiza_bench PRIVATE xendiza)

if(MSVC)
    target_compile_options(xendiza_bench PRIVATE /Zc:preprocessor)
endif()

if(XENDIZA_BENCH_WITH_CAPSTONE)
    find_path(CAPSTONE_INCLUDE_DIR capstone/capstone.h)
    find_library(CAPSTONE_LIBRARY NAMES capstone)
    if(CAPSTONE_INCLUDE_DIR AND CAPSTONE_LIBRARY)
        target_compile_definitions(xendiza_bench PRIVATE XENDIZA_BENCH_WITH_CAPSTONE=1)
        target_include_directories(xendiza_bench PRIVATE ${CAPSTONE_INCLUDE_DIR})
        target_link_libraries(xendiza_bench PRIVATE ${CAPSTONE_LIBRARY})
    else()
        message(WARNING "Capstone requested but not found; benchmark will build without Capstone")
    endif()
endif()

if(XENDIZA_BENCH_WITH_ZYDIS)
    find_package(Zydis CONFIG QUIET)
    if(TARGET Zydis::Zydis)
        target_compile_definitions(xendiza_bench PRIVATE XENDIZA_BENCH_WITH_ZYDIS=1)
        target_link_libraries(xendiza_bench PRIVATE Zydis::Zydis)
        # Zydis' installed cmake target exports /WX /W4 as INTERFACE_COMPILE_OPTIONS,
        # which would force treat-warnings-as-error on the benchmark (and fail the
        # build on benign unused-parameter warnings in xendiza's own headers).
        # Strip those propagated flags so the benchmark uses our own warning policy.
        get_target_property(_zydis_iface_opts Zydis::Zydis INTERFACE_COMPILE_OPTIONS)
        if(_zydis_iface_opts)
            list(REMOVE_ITEM _zydis_iface_opts "/WX" "/W4" "/wd4201")
            set_target_properties(Zydis::Zydis PROPERTIES INTERFACE_COMPILE_OPTIONS "${_zydis_iface_opts}")
        endif()
    else()
        message(WARNING "Zydis requested but not found; benchmark will build without Zydis")
    endif()
endif()

# AVX/AVX2 benchmark: deterministic corpora + xendiza vs Zydis comparison.
find_package(Python3 COMPONENTS Interpreter REQUIRED)

# Opt-in Zydis decode-coverage audit.  The shipping library and ordinary tests
# never depend on Zydis; all audit targets live in this block.
if(XENDIZA_BUILD_ZYDIS_AUDIT)
    include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/ZydisAudit.cmake")
endif()

add_test(NAME xendiza_zydis_audit_unit
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/test/diff/test_zydis_audit_unit.py"
)
set_tests_properties(xendiza_zydis_audit_unit PROPERTIES TIMEOUT 300)
set(AVX_CORPUS "${CMAKE_CURRENT_SOURCE_DIR}/bench/corpus_avx.bin")
set(AVX2_CORPUS "${CMAKE_CURRENT_SOURCE_DIR}/bench/corpus_avx2.bin")
add_custom_command(
    OUTPUT ${AVX_CORPUS} ${AVX2_CORPUS}
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/bench/gen_avx_corpora.py" --isa avx --size 8388608 --output ${AVX_CORPUS}
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/bench/gen_avx_corpora.py" --isa avx2 --size 8388608 --output ${AVX2_CORPUS}
    DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/test/data/vex_avx_inventory.csv"
            "${CMAKE_CURRENT_SOURCE_DIR}/bench/gen_avx_corpora.py"
    COMMENT "Generating AVX/AVX2 benchmark corpora"
)
add_custom_target(avx_corpora DEPENDS ${AVX_CORPUS} ${AVX2_CORPUS})

add_executable(xendiza_bench_avx
    bench/bench_avx.cpp
)

target_link_libraries(xendiza_bench_avx PRIVATE xendiza)
add_dependencies(xendiza_bench_avx avx_corpora)
if(XENDIZA_ENABLE_LTO)
    target_compile_definitions(xendiza_bench_avx PRIVATE XENDIZA_BENCH_WITH_LTO=1)
endif()

if(MSVC)
    target_compile_options(xendiza_bench_avx PRIVATE /Zc:preprocessor)
endif()

if(XENDIZA_BENCH_WITH_ZYDIS)
    if(TARGET Zydis::Zydis)
        target_compile_definitions(xendiza_bench_avx PRIVATE XENDIZA_BENCH_WITH_ZYDIS=1)
        target_link_libraries(xendiza_bench_avx PRIVATE Zydis::Zydis)
    endif()
endif()

# Strict inventory differential harness (public C/C++ API entry points).
add_executable(xendiza_diff_harness
    test/diff/harness.cpp
)
target_link_libraries(xendiza_diff_harness PRIVATE xendiza)
if(MSVC)
    target_compile_options(xendiza_diff_harness PRIVATE /Zc:preprocessor)
endif()

# Deterministic smoke test for the AVX/AVX2 benchmark (requires Zydis).
add_test(NAME xendiza_bench_avx_smoke
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/test/diff/test_bench_avx.py" $<TARGET_FILE:xendiza_bench_avx>
)
set_tests_properties(xendiza_bench_avx_smoke PROPERTIES
    DEPENDS "xendiza_bench_avx;avx_corpora"
)

# Install
include(GNUInstallDirs)
install(TARGETS xendiza
    EXPORT xendizaTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
)
install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(EXPORT xendizaTargets
    FILE xendizaTargets.cmake
    NAMESPACE xendiza::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/xendiza
)
