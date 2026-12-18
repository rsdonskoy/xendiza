# Xendiza

Fast IA-32 and x86-64 instruction-boundary decoder with a compact, generated
instruction descriptor engine.

License: Apache License 2.0. See `LICENSE` for details.

## Goals

- Decode legacy IA-32 and x86-64 instruction boundaries and compact metadata.
- Expose one 8-byte result word shared by the C and C++ APIs.
- Generate stable public instruction/operand/ISA identifiers from reviewed,
  checked-in descriptor registries.
- Keep the production library independent of the generator, Zydis, Lendiza,
  and audit-only tools.

## Public API

The public headers are `include/xendiza/xendiza.hpp`, `include/xendiza/xendiza_c.h`,
and the generated identifier header `include/xendiza/xendiza_ids.hpp`.

### C++

```cpp
#include <xendiza/xendiza.hpp>

std::array<uint8_t, 2> code{0x90, 0x90};
auto di = xendiza::Disasm<64>(gsl::span<const uint8_t>(code));
if (di.valid()) {
    // di.isa(), di.length(), di.is_full(), di.is_isa_only() are available.
    // di.opcode()/di.operand(i) are available for full results.
}
```

`xendiza::Disasm<32>` and `xendiza::Disasm<64>` accept either
`gsl::span<const uint8_t>` or `gsl::span<const std::byte>`.

### C

```c
#include <xendiza/xendiza_c.h>

uint8_t code[] = { 0x90, 0x90 };
xendiza_decoded_instruction_t out = xendiza_disasm64(code, sizeof(code));
uint8_t len = xendiza_decoded_instruction_length(out);
```

The C and C++ entry points return the same public word. `xendiza_disasm32`/`64`
with a null pointer and nonzero size, empty input, or incomplete input returns a
zero-length error word.

### Result word

Every result is a single 64-bit word (`sizeof == 8` on both sides):

| Bits | Meaning |
| --- | --- |
| 0..7 | Decoded length in bytes (`1..15` on success, `0` on failure) |
| 8..15 | Exact `IsaId` on success, or the error code on failure |
| 16..31 | 16-bit `InstructionId` (zero for ISA-only successes) |
| 32..41 | Operand slot 0 (10-bit generated operand id) |
| 42..51 | Operand slot 1 |
| 52..61 | Operand slot 2 |
| 62..63 | Active operand count (`0..3`) |

A successful result is either **full** (known instruction code and up to three
ordered operands) or **ISA-only** (known length and ISA id, instruction code
zero). Descriptor forms with more than three operands are reported as ISA-only
successes. Failed results have zero length, zero identity/opcode, no readable
operands, and one of these error bytes in bits 8..15:

- `0xE0` (`UNKNOWN_ERROR`) for an unrecognized nonzero error byte;
- `0xE1` (`INSUFFICIENT_BUFFER`) when the supplied bytes end before the required
  fields are complete;
- `0xE2` (`UNDEFINED_INSTRUCTION`) for an invalid, rejected, or overlength
  instruction.

Unused operand slots read as `Operand::INVALID` in C++ and
`XENDIZA_OPERAND_INVALID` in C. A successful result never reports more than
three readable operands even if its ISA-only descriptor has more visible
operands.

The C++ spellings `InstructionId::IN_` and `InstructionId::OUT_` preserve
the Windows SDK's `IN` and `OUT` macros. Their IDs remain 250 and 434.
The C names are `XENDIZA_INSTRUCTION_IN` and `XENDIZA_INSTRUCTION_OUT`.

## Core Files

- `include/xendiza/xendiza.hpp` — public C++ `Disasm<32>`/`Disasm<64>` overloads.
- `include/xendiza/xendiza_c.h` — public C ABI declarations.
- `include/xendiza/xendiza_ids.hpp` — generated `InstructionId`, `Operand` and `IsaId` declarations.
- `include/xendiza/detail/xendiza_common.hpp` — shared word layout and inline accessors.
- `test/diff/generate_zydis_descriptors.py` — offline descriptor generator and freshness/publishing checks.
- `src/generated/zydis/` — checked-in generated resolver and tables used by the production adapter.
- `src/descriptor_adapter.cpp` — production bridge from byte input/mode to the shared word.
- `src/xendiza.cpp` — C ABI implementation.
- `example/` — C and C++ example clients.
- `bench/` — length/full metadata and AVX corpus benchmarks.
- `test/diff/` — opt-in Zydis descriptor verification, generation and differential audit tools.

## Build

Requirements: CMake, a C++20 compiler, GSL headers, and GoogleTest for the test
targets. A normal build does not require Python, Zydis, Lendiza, or the rule
export.

```bash
cmake -S . -B build -DCMAKE_PREFIX_PATH="<YOUR_CMAKE_PREFIX_PATH>"
cmake --build build
ctest --test-dir build --output-on-failure
```

Typical targets:

- `xendiza` — production static library.
- `xendiza_tests` — GoogleTest suites.
- `xendiza_c_client` — C ABI smoke client.
- `xendiza_example` — C++ example client.
- `xendiza_bench` — length and metadata benchmark.
- `xendiza_bench_avx` — AVX/AVX2 corpus benchmark.

The generated headers are shipped in the repository. Regenerating them is an
explicit, reviewed `--write` operation; ordinary builds only check/use the
checked-in snapshot. `test/diff/README.md` documents the optional descriptor
verification and audit workflow.

## Runtime Independence and Resolution Boundary

The production library links only the checked-in generated tables and its
adapter. The generator, rule export, Zydis reference, trace helper, audit
harness, Lendiza checkout and verification reports are test-only and are never
included by a normal build. The generator compiles the selector paths into
indexed tables shared by both public APIs. Common legacy forms use a direct
lookup derived from these same tables. Other forms index a page by mode,
encoding, map and opcode, then use the selected fields to reach a prepacked
result and length layout. ModR/M and SIB determine the address bytes through
a separate table. The decoder checks bounds and register constraints before
returning the word. Only audit builds compile the original rule walker.

The compact resolver is intentionally broader than the old hand-written SSE,
VEX, three-byte and x87 operand tables. Inputs represented in the generated
snapshot can therefore return ISA-only metadata where the old decoder returned
a more specific mnemonic; unknown or unsupported encodings return the error
classes above rather than a partial success.

## Scope and Limits

- Two profiles are qualified: legacy 32-bit mode and long 64-bit mode.
- Full results expose an instruction code, exact ISA id and up to three ordered
  operands. ISA-only results expose length and exact ISA id only.
- Concrete register indexes, effective addresses, segment composites and
  instruction text are not expanded in the public word.
- The generated inventory is the source of truth for supported descriptor
  coverage. Unsupported/out-of-profile or structurally invalid encodings fail
  with `0xE2`; a truncated suffix fails with `0xE1`.
- All public input bytes are treated as immutable; decoders never read beyond
  the supplied span or the architectural 15-byte instruction limit.

## Tests and Audit

The ordinary CTest set includes descriptor contract checks, the C client,
public API tests, result-word tests and the example/client smoke checks. The
opt-in audit workflow additionally runs Zydis descriptor verification, strict
inventory checks, publication/freshness checks and the full differential audit.
See `test/diff/README.md` for prerequisites, commands and baseline locations.

## Performance and Size Baseline

The pre-switch baseline was taken at revision `6a076b0` on Windows x64 with
MSVC 14.44.35207, Ninja Release, `/O2 /Ob2 /DNDEBUG`, and LTO off. Both builds
use the same compiler and flags. The comparison below is a local single-host
measurement, not a cross-platform guarantee.

Throughput in MiB/s on the same inputs. The middle column records the first
generated resolver, which searched pages and scanned rules. The final column
uses indexed tables throughout.

| Input | Mode | `6a076b0` | Rule scan | Indexed tables |
| --- | ---: | ---: | ---: | ---: |
| Common length scan | 64 | 99.07 | 19.33 | **348.69** |
| Common length scan | 32 | 59.89 | 24.90 | **364.49** |
| `ntdll` length scan | 64 | 79.39 | 23.14 | 251.27 |
| `ntdll` length scan | 32 | 49.05 | 24.37 | 222.11 |
| Synthetic metadata scan | 64 | 107.32 | 23.84 | 274.32 |
| AVX length scan | 64 | 197.18 | 62.07 | 165.96 |
| AVX length scan | 32 | 161.18 | 65.86 | 171.42 |

The common control uses the original 8 MiB input and 30 iterations of
`Disasm<32>` and `Disasm<64>`. Three runs of the original driver gave
306.60–362.49 MiB/s in 64-bit mode and 330.64–367.46 MiB/s in 32-bit mode.
The table reports medians. Every run decoded 99,287,040 and 104,202,240
instructions respectively, with zero errors and a length checksum of
251,658,240. The built-in control reproduces the same bytes and checks
those counts automatically.

```bat
xendiza_bench.exe --common --mb 8 --iters 30
```

The `ntdll` fixture (1,482,752 bytes, 10 iterations) and the synthetic
metadata scan (`xendiza_bench.exe --mb 8 --iters 30`) also report medians
of three runs. Both generated versions rejected 10,860 bytes in 32-bit
mode and 260 in 64-bit mode on `ntdll`. The old revision rejected 8,800
and 1,640 respectively, so its scan followed different boundaries.

The AVX comparison uses the 8,387,113-byte corpus generated from the
`6a076b0` inventory, 10 inner iterations, 10 samples and one warmup.
Both modes decoded 12,963,510 instructions with zero errors per sample.
The 64-bit AVX result remains below the old revision.

The generated runtime arrays shrank from 401,488 to 168,030 bytes.
With the same Release flags and external reference decoders disabled,
`xendiza.lib` went from 1,494,808 to 437,864 to 194,410 bytes. The linked
`xendiza_bench.exe` went from 1,158,656 to 462,848 to 231,936 bytes.
The final benchmark includes the new common control. Its COFF sections
measure 0xA000 for `.text`, 0x2E000 for `.rdata` and 0x1000 each for
`.data` and `.pdata`.

## Authorship and References

- Basic x86/x86-64 instruction and public API work was developed in this
  repository with AI assistance for later family coverage.
- Intel 64 and IA-32 Architectures Software Developer Manuals.
- Zydis v4.1.1 and Zycore (test-only reference and portable descriptor source).

---
Last Updated: 2026-12
