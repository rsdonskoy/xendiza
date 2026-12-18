# Opt-in coverage audit against a pinned Zydis checkout.
#
# This file is included by the top-level CMakeLists only when
# XENDIZA_BUILD_ZYDIS_AUDIT is enabled.  The shipping xendiza target and the
# ordinary test targets do not link or include anything from Zydis.

if(NOT XENDIZA_ZYDIS_SOURCE_DIR)
    message(FATAL_ERROR
        "XENDIZA_BUILD_ZYDIS_AUDIT is enabled but XENDIZA_ZYDIS_SOURCE_DIR is empty.\n"
        "Point it at a clean git checkout of Zydis v4.1.1 with its pinned "
        "dependencies/zycore submodule.")
endif()

get_filename_component(XENDIZA_ZYDIS_SOURCE_DIR "${XENDIZA_ZYDIS_SOURCE_DIR}" ABSOLUTE)

set(_zydis_verify "${CMAKE_CURRENT_SOURCE_DIR}/test/diff/zydis_audit/verify_reference.py")
execute_process(
    COMMAND "${Python3_EXECUTABLE}" "${_zydis_verify}"
            --source-dir "${XENDIZA_ZYDIS_SOURCE_DIR}"
    RESULT_VARIABLE _zydis_verify_result
    OUTPUT_VARIABLE _zydis_verify_stdout
    ERROR_VARIABLE _zydis_verify_stderr
)
if(NOT _zydis_verify_result EQUAL 0)
    message(FATAL_ERROR
        "Pinned Zydis reference check failed:\n${_zydis_verify_stderr}")
endif()
message(STATUS "${_zydis_verify_stdout}")

set(_zycore_root "${XENDIZA_ZYDIS_SOURCE_DIR}/dependencies/zycore")
set(_zydis_root "${XENDIZA_ZYDIS_SOURCE_DIR}")
set(XENDIZA_ZYDIS_AUDIT_DIR "${CMAKE_BINARY_DIR}/zydis-audit")
set(XENDIZA_ZYDIS_AUDIT_BIN_DIR "${XENDIZA_ZYDIS_AUDIT_DIR}/bin")

file(MAKE_DIRECTORY "${XENDIZA_ZYDIS_AUDIT_DIR}")
file(WRITE "${XENDIZA_ZYDIS_AUDIT_DIR}/source-dir.txt"
    "${XENDIZA_ZYDIS_SOURCE_DIR}\n")
file(WRITE "${XENDIZA_ZYDIS_AUDIT_DIR}/helper-dir.txt"
    "${XENDIZA_ZYDIS_AUDIT_BIN_DIR}\n")

# Zycore is built from the pinned source of the supplied checkout.  Installed
# Zydis packages hide the internal tables the audit needs, so the audit never
# consumes a system Zydis/Zycore package.
set(_zycore_sources
    "${_zycore_root}/src/API/Memory.c"
    "${_zycore_root}/src/API/Process.c"
    "${_zycore_root}/src/API/Synchronization.c"
    "${_zycore_root}/src/API/Terminal.c"
    "${_zycore_root}/src/API/Thread.c"
    "${_zycore_root}/src/Allocator.c"
    "${_zycore_root}/src/ArgParse.c"
    "${_zycore_root}/src/Bitset.c"
    "${_zycore_root}/src/Format.c"
    "${_zycore_root}/src/List.c"
    "${_zycore_root}/src/String.c"
    "${_zycore_root}/src/Vector.c"
    "${_zycore_root}/src/Zycore.c"
)
add_library(xendiza_zydis_zycore STATIC ${_zycore_sources})
target_include_directories(xendiza_zydis_zycore PUBLIC "${_zycore_root}/include")
target_compile_definitions(xendiza_zydis_zycore PUBLIC ZYCORE_STATIC_BUILD)
if(MSVC)
    target_compile_definitions(xendiza_zydis_zycore PRIVATE _CRT_SECURE_NO_WARNINGS)
    target_compile_options(xendiza_zydis_zycore PRIVATE /wd4201)
endif()

set(_zydis_core_sources
    "${_zydis_root}/src/MetaInfo.c"
    "${_zydis_root}/src/Mnemonic.c"
    "${_zydis_root}/src/Register.c"
    "${_zydis_root}/src/Segment.c"
    "${_zydis_root}/src/SharedData.c"
    "${_zydis_root}/src/String.c"
    "${_zydis_root}/src/Utils.c"
    "${_zydis_root}/src/Zydis.c"
    "${_zydis_root}/src/Decoder.c"
    "${_zydis_root}/src/DecoderData.c"
)
add_library(xendiza_zydis_core STATIC ${_zydis_core_sources})
target_include_directories(xendiza_zydis_core
    PUBLIC "${_zydis_root}/include"
    PRIVATE "${_zydis_root}/src")
target_compile_definitions(xendiza_zydis_core PUBLIC ZYDIS_STATIC_BUILD)
target_link_libraries(xendiza_zydis_core PUBLIC xendiza_zydis_zycore)
if(MSVC)
    target_compile_definitions(xendiza_zydis_core PRIVATE _CRT_SECURE_NO_WARNINGS)
    target_compile_options(xendiza_zydis_core PRIVATE /wd4201)
endif()

# Trace instrumentation is generated in the build tree; the pinned checkout
# itself is never modified.
file(READ "${_zydis_root}/src/Decoder.c" _zydis_decoder_source)
set(_trace_include
    "#include <Zydis/Internal/SharedData.h>")
string(FIND "${_zydis_decoder_source}" "${_trace_include}" _trace_include_pos)
if(_trace_include_pos EQUAL -1)
    message(FATAL_ERROR "Unexpected Zydis Decoder.c layout; expected ${_trace_include}")
endif()
string(REPLACE "${_trace_include}"
    "${_trace_include}\n\nextern void ZydisAuditTraceDefinition(ZydisInstructionEncoding encoding, ZyanU16 id);\nextern void ZydisAuditTraceFallback(void);"
    _zydis_decoder_source "${_zydis_decoder_source}")
set(_definition_call
    "ZydisGetInstructionDefinition(instruction->encoding, node->value, &definition);")
string(FIND "${_zydis_decoder_source}" "${_definition_call}" _definition_call_pos)
if(_definition_call_pos EQUAL -1)
    message(FATAL_ERROR "Unexpected Zydis Decoder.c layout; expected definition lookup")
endif()
string(REPLACE "${_definition_call}"
    "ZydisAuditTraceDefinition(instruction->encoding, node->value);\n                ZydisGetInstructionDefinition(instruction->encoding, node->value, &definition);"
    _zydis_decoder_source "${_zydis_decoder_source}")
set(_fallback_marker
    "                temp = ZYAN_NULL;")
string(FIND "${_zydis_decoder_source}" "${_fallback_marker}" _fallback_marker_pos)
if(_fallback_marker_pos EQUAL -1)
    message(FATAL_ERROR "Unexpected Zydis Decoder.c layout; expected fallback reset")
endif()
string(REPLACE "${_fallback_marker}"
    "                ZydisAuditTraceFallback();\n                temp = ZYAN_NULL;"
    _zydis_decoder_source "${_zydis_decoder_source}")
set(_traced_decoder "${XENDIZA_ZYDIS_AUDIT_DIR}/Decoder.traced.c")
file(WRITE "${_traced_decoder}" "${_zydis_decoder_source}")

set(_zydis_traced_sources ${_zydis_core_sources})
list(REMOVE_ITEM _zydis_traced_sources "${_zydis_root}/src/Decoder.c")
list(APPEND _zydis_traced_sources "${_traced_decoder}"
    "${CMAKE_CURRENT_SOURCE_DIR}/test/diff/zydis_audit/trace_hook.c")
add_library(xendiza_zydis_traced STATIC ${_zydis_traced_sources})
target_include_directories(xendiza_zydis_traced
    PUBLIC "${_zydis_root}/include"
    PRIVATE "${_zydis_root}/src")
target_compile_definitions(xendiza_zydis_traced PUBLIC ZYDIS_STATIC_BUILD)
target_link_libraries(xendiza_zydis_traced PUBLIC xendiza_zydis_zycore)
if(MSVC)
    target_compile_definitions(xendiza_zydis_traced PRIVATE _CRT_SECURE_NO_WARNINGS)
    target_compile_options(xendiza_zydis_traced PRIVATE /wd4201)
endif()

add_executable(xendiza_zydis_reference
    test/diff/zydis_audit/reference_decoder.cpp)
target_link_libraries(xendiza_zydis_reference PRIVATE xendiza_zydis_core)
if(MSVC)
    target_compile_options(xendiza_zydis_reference PRIVATE /Zc:preprocessor)
endif()

add_executable(xendiza_zydis_trace
    test/diff/zydis_audit/trace_helper.cpp)
target_link_libraries(xendiza_zydis_trace PRIVATE xendiza_zydis_traced)
if(MSVC)
    target_compile_options(xendiza_zydis_trace PRIVATE /Zc:preprocessor)
endif()

foreach(_audit_target
        xendiza_zydis_reference
        xendiza_zydis_trace)
    set_target_properties(${_audit_target} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${XENDIZA_ZYDIS_AUDIT_BIN_DIR}"
        RUNTIME_OUTPUT_DIRECTORY_DEBUG "${XENDIZA_ZYDIS_AUDIT_BIN_DIR}"
        RUNTIME_OUTPUT_DIRECTORY_RELEASE "${XENDIZA_ZYDIS_AUDIT_BIN_DIR}"
        RUNTIME_OUTPUT_DIRECTORY_RELWITHDEBINFO "${XENDIZA_ZYDIS_AUDIT_BIN_DIR}"
        RUNTIME_OUTPUT_DIRECTORY_MINSIZEREL "${XENDIZA_ZYDIS_AUDIT_BIN_DIR}")
endforeach()

set(XENDIZA_ZYDIS_AUDIT_ENABLED TRUE)

add_test(NAME xendiza_zydis_audit_helpers
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/test/diff/test_zydis_audit_helpers.py"
        --reference $<TARGET_FILE:xendiza_zydis_reference>
        --trace $<TARGET_FILE:xendiza_zydis_trace>
        --harness $<TARGET_FILE:xendiza_diff_harness>
        --source-dir "${XENDIZA_ZYDIS_SOURCE_DIR}"
)
set_tests_properties(xendiza_zydis_audit_helpers PROPERTIES TIMEOUT 600)

add_test(NAME xendiza_zydis_audit_config
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/test/diff/test_zydis_audit_config.py"
        --repo-root "${CMAKE_CURRENT_SOURCE_DIR}"
        --cmake "${CMAKE_COMMAND}"
        --prefix-path "${CMAKE_PREFIX_PATH}"
        --gsl-dir "${Microsoft.GSL_DIR}"
        --gtest-dir "${GTest_DIR}"
        --generator "${CMAKE_GENERATOR}"
        --generator-platform "${CMAKE_GENERATOR_PLATFORM}"
        --make-program "${CMAKE_MAKE_PROGRAM}"
)
set_tests_properties(xendiza_zydis_audit_config PROPERTIES
    TIMEOUT 1800
    SKIP_RETURN_CODE 77
)

add_test(NAME xendiza_zydis_audit_run
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/test/diff/audit_zydis.py"
        --build-dir "${CMAKE_BINARY_DIR}"
        --harness $<TARGET_FILE:xendiza_diff_harness>
        --compare-baseline "${CMAKE_CURRENT_SOURCE_DIR}/test/data/zydis_audit_production.json"
)
add_test(NAME xendiza_vex_inventory_strict
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/test/diff/check_inventory_strict.py"
        --harness $<TARGET_FILE:xendiza_diff_harness>)
set_tests_properties(xendiza_zydis_audit_run PROPERTIES TIMEOUT 1800)

# The descriptor probe is test-only and independently links neither Xendiza
# nor Zydis.  It is compiled from the published snapshot in the source tree.
add_executable(xendiza_zydis_descriptor_probe
    test/diff/zydis_descriptor_probe.cpp)
target_include_directories(xendiza_zydis_descriptor_probe PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/src/generated/zydis")
target_compile_features(xendiza_zydis_descriptor_probe PRIVATE cxx_std_20)
set_target_properties(xendiza_zydis_descriptor_probe PROPERTIES
    CXX_EXTENSIONS OFF
    RUNTIME_OUTPUT_DIRECTORY "${XENDIZA_ZYDIS_AUDIT_BIN_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_DEBUG "${XENDIZA_ZYDIS_AUDIT_BIN_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_RELEASE "${XENDIZA_ZYDIS_AUDIT_BIN_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_RELWITHDEBINFO "${XENDIZA_ZYDIS_AUDIT_BIN_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_MINSIZEREL "${XENDIZA_ZYDIS_AUDIT_BIN_DIR}")

add_test(NAME xendiza_zydis_descriptor_dispatch
    COMMAND xendiza_zydis_descriptor_probe --check-dispatch)

set(_descriptor_rules "${XENDIZA_ZYDIS_RULES}")
if(_descriptor_rules)
    get_filename_component(_descriptor_rules "${_descriptor_rules}" ABSOLUTE)
    if(NOT EXISTS "${_descriptor_rules}")
        message(FATAL_ERROR
            "XENDIZA_ZYDIS_RULES points at a missing portable rule export: "
            "${_descriptor_rules}")
    endif()

    add_test(NAME xendiza_zydis_descriptor_unit
        COMMAND ${Python3_EXECUTABLE}
            "${CMAKE_CURRENT_SOURCE_DIR}/test/diff/test_zydis_descriptor_tools.py"
            --rules "${_descriptor_rules}"
    )
    set_tests_properties(xendiza_zydis_descriptor_unit PROPERTIES TIMEOUT 300)

    add_test(NAME xendiza_zydis_descriptor_publication
        COMMAND ${Python3_EXECUTABLE}
            "${CMAKE_CURRENT_SOURCE_DIR}/test/diff/test_zydis_descriptor_tools.py"
            --rules "${_descriptor_rules}"
            --publication-test "${XENDIZA_ZYDIS_AUDIT_DIR}"
    )
    set_tests_properties(xendiza_zydis_descriptor_publication PROPERTIES
        TIMEOUT 300 DEPENDS xendiza_zydis_audit_run)

    add_test(NAME xendiza_zydis_descriptor_check
        COMMAND ${Python3_EXECUTABLE}
            "${CMAKE_CURRENT_SOURCE_DIR}/test/diff/generate_zydis_descriptors.py"
            --rules "${_descriptor_rules}"
            --build-dir "${XENDIZA_ZYDIS_AUDIT_DIR}/descriptor-check"
            --output-dir "${CMAKE_CURRENT_SOURCE_DIR}/src/generated/zydis"
            --manifest "${CMAKE_CURRENT_SOURCE_DIR}/test/data/zydis_audit_manifest.json"
            --check
    )
    set_tests_properties(xendiza_zydis_descriptor_check PROPERTIES TIMEOUT 300)

    add_test(NAME xendiza_zydis_descriptor_verify
        COMMAND ${Python3_EXECUTABLE}
            "${CMAKE_CURRENT_SOURCE_DIR}/test/diff/verify_zydis_descriptors.py"
            --rules "${_descriptor_rules}"
            --decoder-tables "${XENDIZA_ZYDIS_SOURCE_DIR}/src/Generated/DecoderTables.inc"
            --inventory "${XENDIZA_ZYDIS_AUDIT_DIR}/zydis_inventory.csv"
            --reference $<TARGET_FILE:xendiza_zydis_reference>
            --trace $<TARGET_FILE:xendiza_zydis_trace>
            --probe $<TARGET_FILE:xendiza_zydis_descriptor_probe>
            --harness $<TARGET_FILE:xendiza_diff_harness>
            --output-dir "${CMAKE_CURRENT_SOURCE_DIR}/src/generated/zydis"
            --manifest "${CMAKE_CURRENT_SOURCE_DIR}/test/data/zydis_audit_manifest.json"
            --report "${XENDIZA_ZYDIS_AUDIT_DIR}/descriptor-verification.json"
    )
    set_tests_properties(xendiza_zydis_descriptor_verify PROPERTIES
        TIMEOUT 1800
        DEPENDS xendiza_zydis_audit_run
    )

    add_test(NAME xendiza_zydis_descriptor_measure
        COMMAND ${Python3_EXECUTABLE}
            "${CMAKE_CURRENT_SOURCE_DIR}/test/diff/measure_zydis_descriptors.py"
            --rules "${_descriptor_rules}"
            --compiler "${CMAKE_CXX_COMPILER}"
            --out "${XENDIZA_ZYDIS_AUDIT_DIR}/descriptor-footprint.json"
    )
    set_tests_properties(xendiza_zydis_descriptor_measure PROPERTIES TIMEOUT 1800)
else()
    message(STATUS
        "Zydis descriptor CTests are not registered; set XENDIZA_ZYDIS_RULES "
        "to the reviewed portable zydis-rules-v2.jsonl export")
endif()
