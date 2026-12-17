# Syntax/instantiation probes for the packed decode-result token.
#
# Parameters:
#   CXX      - C++ compiler executable
#   CXX_ID   - CMAKE_CXX_COMPILER_ID
#   INCLUDES - ;-list of include directories
#   OBJ      - output object path (used for the PASS control)
#   SOURCE   - translation unit to compile
#   EXPECT   - PASS or FAIL

if(NOT DEFINED CXX OR NOT DEFINED SOURCE OR NOT DEFINED EXPECT)
    message(FATAL_ERROR "RunCompileFailTest.cmake requires CXX, SOURCE and EXPECT")
endif()

set(_args "")
if(CXX_ID STREQUAL "MSVC")
    list(APPEND _args /nologo /std:c++20 /Zc:preprocessor /c /EHsc)
    if(DEFINED OBJ)
        list(APPEND _args "/Fo${OBJ}")
    endif()
    foreach(_dir IN LISTS INCLUDES)
        list(APPEND _args "/I${_dir}")
    endforeach()
else()
    list(APPEND _args -std=c++20 -c)
    if(DEFINED OBJ)
        list(APPEND _args -o "${OBJ}")
    endif()
    foreach(_dir IN LISTS INCLUDES)
        list(APPEND _args "-I${_dir}")
    endforeach()
endif()

execute_process(
    COMMAND "${CXX}" ${_args} "${SOURCE}"
    RESULT_VARIABLE _result
    OUTPUT_VARIABLE _stdout
    ERROR_VARIABLE _stderr
)

if(EXPECT STREQUAL "FAIL")
    if(_result EQUAL 0)
        message(FATAL_ERROR "expected compile failure but ${SOURCE} compiled cleanly")
    endif()
    # Reject a probe that failed for an unrelated reason (missing header, bad
    # flag); every negative case is a static_assert in the factory or its
    # constexpr precondition.
    set(_diagnostics "${_stdout}\n${_stderr}")
    if(NOT _diagnostics MATCHES "C2338|static_assert|static assertion")
        message(FATAL_ERROR "compile failed without a static_assert diagnostic for ${SOURCE}:\n${_diagnostics}")
    endif()
    message(STATUS "compile rejected as expected (exit ${_result}): ${SOURCE}")
elseif(EXPECT STREQUAL "PASS")
    if(NOT _result EQUAL 0)
        message(FATAL_ERROR "valid control ${SOURCE} failed to compile (exit ${_result}):\n${_stdout}\n${_stderr}")
    endif()
    message(STATUS "valid control compiled: ${SOURCE}")
else()
    message(FATAL_ERROR "EXPECT must be PASS or FAIL, got '${EXPECT}'")
endif()
