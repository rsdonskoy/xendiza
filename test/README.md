# xendiza Test Suite

This directory contains the public-API, ABI, descriptor-contract and C-client
tests for the generated-descriptor production decoder. The legacy hand-written
decoder suites have been removed; their applicable public expectations live in
`test_public_api.cpp` and in the opt-in Zydis audit fixtures.

## Native test files

### `test_public_api.cpp`

Checks both `xendiza::Disasm<32/64>` byte-span overloads and the C ABI for
identical public words. It covers representative LEGACY, MMX, x87, SSE,
three-byte, 3DNow!, VEX, EVEX, XOP and MVEX inputs, tier selection, truncation
and invalid-input error classes, mixed-tier linear scans, null pointers, empty
spans and prefix behavior.

### `test_decode_result_token.cpp`

Independent golden words and accessor tests for the shared 64-bit result word:
length/ISA/id/slot layout, full versus ISA-only validity, `E100`/`E200` failure
words and error accessors, zero-initialization, inactive slots, out-of-range
operand reads and large generated ids.

### `test_descriptor_contract.cpp`

Compile-time checks that the generated C and C++ identifier declarations agree
in names, aliases and values, that ids are stable within the checked-in
snapshot, and that descriptor/header invariants hold. It does not link the
generator or reference decoder.

### `test_abi_baseline.cpp`

Checks the C/C++ public ABI, the 8-byte result word and baseline public
identifier compatibility.

### `test_c_client.c`

Compiled as a C translation unit to verify the C headers, C entry points,
accessors, error handling and C/C++ parity when linked against the library.

## CTest integration

Use a clean build directory:

```bash
cmake -S . -B build -DCMAKE_PREFIX_PATH="<YOUR_PREFIX>"
cmake --build build
ctest --test-dir build --output-on-failure
```

The directory-level CMake tests also build and run the example and C client and
verify that consumers advance by length and only unpack operands for full
results.

## Opt-in descriptor and audit tools

`test/diff/` contains the optional, test-only Zydis infrastructure:

- `generate_zydis_descriptors.py`, `verify_zydis_descriptors.py`,
  `measure_zydis_descriptors.py`, `zydis_descriptor_data.py` — snapshot
  generation, independent verification and footprint measurement;
- `audit_zydis.py`, `check_inventory_strict.py` — full differential audit and
  strict inventory replay against pinned reference metadata;
- `harness.cpp`, `zydis_descriptor_probe.cpp` — standalone public-word and
  resolver probes;
- `test_*_unit.py`, `test_*_helpers.py`, `test_zydis_audit_config.py`,
  `test_zydis_descriptor_tools.py`, `test_bench_avx.py` — Python test drivers.

See [`test/diff/README.md`](diff/README.md) for prerequisites, commands and the
versioned baseline artifacts.

Test counts and names are reported by `ctest -N`; this document does not
duplicate a numeric total.
