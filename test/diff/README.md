# Differential audit and Zydis descriptor tooling (opt-in, test-only)

This directory contains the optional verification and audit tools for the
generated instruction-descriptor engine. None of these tools are compiled or
linked into a normal `xendiza` build. The pinned reference is Zydis v4.1.1;
exact Zydis/Zycore revisions, links and licenses are recorded in
`test/data/zydis_audit_manifest.json`.

## Prerequisites

- A clean checkout of Zydis v4.1.1 with its pinned `dependencies/zycore`
  submodule, used only by the test-only reference/trace helpers.
- Python 3.10+, CMake, GSL and GoogleTest.
- For descriptor regeneration, the reviewed portable rule export
  (`zydis-rules-v2.jsonl`) produced by the separate Lendiza exporter. The normal
  library and verification of the checked-in snapshot do not need that export.

## Normal and audit builds

Normal production build:

```bat
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release ^
      -DCMAKE_PREFIX_PATH=C:/devdrv/usr
cmake --build build
ctest --test-dir build --output-on-failure
```

Audit-enabled build (replace SDK/Zydis paths for your machine):

```bat
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
cmake -S . -B build-audit-ninja -G Ninja -DCMAKE_BUILD_TYPE=Release ^
      -DCMAKE_PREFIX_PATH=C:/devdrv/usr ^
      -DXENDIZA_BUILD_ZYDIS_AUDIT=ON ^
      -DXENDIZA_ZYDIS_SOURCE_DIR=C:/devdrv/tmp/xendiza-audit/zydis
cmake --build build-audit-ninja -j 8
```

The audit build adds the reference decoder, trace/probe executables, the
differential harness, Python tests and the descriptor CTests. The production
library remains built from shipped headers and checked-in tables only.

## Audit run and production baseline

Run the full public differential audit:

```bat
python test/diff/audit_zydis.py --build-dir build-audit-ninja ^
    --compare-baseline test/data/zydis_audit_production.json
```

The audit writes five sorted artifacts under
`build-audit-ninja/zydis-audit/`:

- `zydis_inventory.csv` — every candidate form with source constraints,
  witness bytes, outcome, reference metadata and all three public API results;
- `coverage.json` — provenance, profiles, totals, exclusions, unresolved forms,
  negative probes and grouped outcomes;
- `coverage.md` — human-readable summary of the same data;
- `missing.csv` — reference-valid forms reported invalid by production;
- `mismatch.csv` — reference-valid forms whose fields differ from the tier
  contract.

To repeat and compare without modifying the baseline:

```bat
python test/diff/audit_zydis.py --build-dir build-audit-ninja ^
    --output-dir build-audit-ninja/zydis-audit-repeat ^
    --compare-baseline test/data/zydis_audit_production.json
```

The production CTest runs this comparison automatically. The audit exits
nonzero for any unmatched form, incorrectly rejected or accepted probe,
or baseline difference. A sorted SHA-256 digest covers positive form keys,
probe IDs, modes and input bytes so equal-sized substitutions are visible.
`baseline_comparison.json` lists changed fields. A failed run cannot write a
baseline. To propose a replacement, use `--write-baseline` with a new path
under the build directory and review it before promotion. The
current production baseline is `test/data/zydis_audit_production.json`
(`api_token_format: 2`, schema 2). It records 18,977 candidate forms — all
matched, with 821 full / 8,185 ISA-only legacy-32 results and 973 full / 8,998
ISA-only long-64 results. Negative probes: 20,322 rejected inputs, zero false
acceptances and zero error mismatches. The two historical evidence files remain
unchanged: `test/data/zydis_audit_baseline.json` (four-slot M0) and
`test/data/zydis_audit_pack_result_token.json` (five-slot packed token).

## Public input and tier rules checked by the audit

The public result is one 64-bit word shared by C and C++. A successful word has
a nonzero decoded length, an exact generated `IsaId`, and either a full
instruction code with up to three ordered operands or an ISA-only success with
zero instruction code. Five-or-more-operand metadata is reported ISA-only.
Failures have zero length, zero identity and

- `0xE1` (`INSUFFICIENT_BUFFER`) when the supplied bytes end before the required
  fields are complete;
- `0xE2` (`UNDEFINED_INSTRUCTION`) for invalid, rejected or overlength
  encodings.

The audit compares the exact error byte and rejects leaked success fields in a
failed word. A successful word never exposes an inactive or out-of-range
operand. Decoding reads no byte beyond the supplied span or the architectural
15-byte limit.

## Fixture mapping for the API migration

The old hand-written SSE, VEX, three-byte, x87 and address-size unit tests were
superseded by generated descriptor behavior; their retained exact expectations
are now in `test_public_api.cpp`, the strict VEX inventory and the audit
vectors. The mapping used for this integration is:

| Old fixture family | Production mapping |
| --- | --- |
| One-byte LEGACY, IMUL, moffs, XBEGIN, branch/prefix and address-size cases | **Retained as full** where the descriptor is in the 90-name LEGACY policy; exact public words are checked in `test_public_api.cpp` and the audit. |
| Legacy SSE, SSE2/SSE3/SSSE3/SSE4/AES/PCLMUL, three-byte, x87 and MMX-family forms | **Tier-changed** where the old decoder returned a private mnemonic/operand expansion. The public contract now exposes the generated ISA id and, for compact/full forms with at most three operands, generated instruction/operand ids; otherwise it is ISA-only. Representative vector, three-byte, x87 and MMX words are in `test_public_api.cpp`. |
| VEX/AVX/AVX2 inventory | **1619 mode/row cases** are replayed by `check_inventory_strict.py`. 10 rows that the old decoder rejected (`VPGATHERDD`, VMOVD-circular, VCVTSI2SS, VCVTTSS2SI, VPEXTRD, VPINSRD, VPSRLW/PSRAD/PSLLDQ and their register forms) are **newly accepted** after verification against the pinned reference. 50 invalid rows remain required `E2` rejections. Previously accepted rows are **tier-changed/retained** according to the generated full-vs-ISA-only result. |
| Address-size, prefix and reserved-selector negatives | **Retained as negative** when reference-rejected; public results must report `E1`/`E2` exactly and never leak decoded fields. The audit carries 1,341 reserved-selector, 18,979 truncation and 4 boundary negatives. |
| C/C++ API surface | **New exact-word fixtures** assert identical bytes for both C++ span overloads and both C entry points, including zero-length null/empty input and mixed-tier linear scans. |

The `xendiza_vex_inventory_strict` CTest maps the inventory's ISA names
through the reviewed ISA registry and checks the exact 64-bit result and
accessors for C and both C++ overloads on every supported and invalid row.

## Descriptor snapshot verification, generation and measurement

The checked-in snapshot lives under `src/generated/zydis/`. It contains the
private resolver header, deployed tables, generated public identifiers plus
provenance/license files. The generator and verification code do not become
production dependencies.

The generated public declarations are `include/xendiza/xendiza_ids.hpp`
and `include/xendiza/xendiza_ids.h`. Instruction, operand
and ISA registries are reviewed, append-only inputs. Aliases and tier policy are
reviewed separately in:

- `test/data/zydis_descriptor_policy.json` — exact 90-name raw LEGACY allowlist;
- `test/data/zydis_descriptor_isa_registry.json` — exact append-only ISA ids;
- `test/data/zydis_descriptor_constraints.json`;
- `test/data/zydis_descriptor_mapping.json` — path/form evidence.

Offline snapshot operations (only when a reviewed snapshot update is needed):

```bat
set XENDIZA_ZYDIS_RULES=C:/path/to/exports/zydis-rules-v2.jsonl
python test/diff/generate_zydis_descriptors.py --rules %XENDIZA_ZYDIS_RULES% ^
    --build-dir build-audit-ninja --check
python test/diff/generate_zydis_descriptors.py --rules %XENDIZA_ZYDIS_RULES% ^
    --build-dir build-audit-ninja --write
```

`--check` is read-only and fails on stale managed files. `--write` stages all
managed artifacts, compile-checks headers/probes, runs the independent
verifier against the staged directory and publishes only after every check
passes; failures restore the previous snapshot. Regeneration from the same
inputs in another build directory must be byte-identical.

Run the descriptor checks with the build that has the rule export configured:

```bat
ctest --test-dir build-audit-ninja -R xendiza_zydis_descriptor --output-on-failure
```

Registered checks cover unit/policy/mapping invariants, publication rollback
and injected failure, byte-for-byte freshness, independent path/form verification,
the all-full control footprint, and idle/64-bit fault injection. The verifier
checks every positive candidate in both directions, exact length/ISA/tier/
ordered operands, 56,381 vector prefix mutations, 3,256 MVEX.SSS variants,
focused register/REX/mask
fixtures, all 16,901 pre-merge paths, 641 documented Xendiza exclusions and
Lendiza's separate 1,165 witness rejections. The pinned totals are 18,977
positive rows and 20,322 negative probes.

The production resolver uses generated opcode and selector tables. Defining
`XENDIZA_ZYDIS_DESCRIPTOR_AUDIT` in the isolated probe also enables the
original rule walker. The probe compares every result word against that
walker. The production verification CTest additionally uses `--harness`
to replay the same queries through the three public entry points.
The `xendiza_zydis_descriptor_dispatch` test exercises both legacy
opcode maps, every ModR/M byte and the prefix states used by the short table.
It also compares the general table, exact-length spans and truncated inputs.
The footprint report counts only the tables compiled into production.

The portable schema-2 export omits MVEX functionality. The supplemental
`mvex_sss_masks_hex` constraint holds one byte per definition in index order.
Bit `i` permits SSS value `i`. The staged verifier reconstructs these bytes
from the pinned `Decoder.c` and `Generated/InstructionDefinitions.inc`,
checks each definition name and rejects missing or mismatched metadata.

## Updating a reviewed snapshot

Do not refresh baselines silently. Update the external pinned Zydis/Zycore
checkout and rule export, review rule counts, digests, constraints, ISA
assignments and path evidence, then run `--write`, the full audit, all
descriptor CTests and strict VEX replay. A changed key, unexplained outcome,
metadata gap or error-class mismatch blocks publication. Only after those
checks pass may a reviewer replace the production baseline JSON; the historical
four-slot and five-slot files must remain intact.
