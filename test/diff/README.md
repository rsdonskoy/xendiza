# Differential test vectors from Zydis and Capstone

This directory converts test data from the [Zydis](https://github.com/zyantific/zydis)
and [Capstone](https://github.com/capstone-engine/capstone) projects into
differential vectors for xendiza, and runs a comparison against the decoder.

## Why external vectors

The hand-written GoogleTest suites assert xendiza against itself. These vectors
assert it against two independent, widely validated decoders:

- **Capstone** test data (`tests/details/x86.yaml`, `tests/MC/X86/*.s.yaml`,
  `tests/issues/x86-*.yaml`) is ported from LLVM MC tests — independent ground
  truth with structured operand details (type/size/prefix/modrm) in
  `details/x86.yaml`, plus mnemonic/length expectations elsewhere.
- **Zydis** regression cases (`tests/cases/default_*.in/.out`) carry full
  ZydisInfo dumps (mnemonic, length, explicit operand types+sizes). They are
  fuzzer-derived crash regressions, so they are great edge-case byte streams;
  expectations are Zydis-generated (useful for differential agreement, less so
  as independent truth).

## Layout

- `gen_vectors.py` — parses `third_party/` YAML / ZydisInfo dumps into
  `out/streams.jsonl` (byte stream + expected instruction sequence).
- `harness.cpp` — decodes each stream linearly with xendiza and prints
  per-instruction results. Uses a minimal `gsl/span` shim
  (`gsl/span`) instead of Microsoft.GSL.
- `build.bat` — compiles the harness with MSVC (no CMake/GTest/GSL needed);
  binaries and objects go to `out/`.
- `compare.py` — runs the harness, normalizes representation differences
  (AT&T vs Intel operand order, sign-extended immediates, segment composites,
  string-op no-operand policy), and reports match/mismatch statistics plus
  `out/report.json`.

All generated artifacts live in `out/` (gitignored).

## Usage

Run from the repo root:

```bash
python test/diff/gen_vectors.py     # rebuild out/streams.jsonl from third_party/
cmd //c test/diff/build.bat         # build out/harness.exe (MSVC dev environment)
python test/diff/compare.py         # run and report
```

## Zydis decode-coverage audit (opt-in)

The coverage audit is test-only tooling; it compares both public Xendiza APIs
against a pinned Zydis v4.1.1 reference decoder for 32-bit legacy mode and
64-bit long mode. The exact Zydis and Zycore revisions, upstream links and
license metadata are recorded in
[`test/data/zydis_audit_manifest.json`](../data/zydis_audit_manifest.json).
The historical M0 compact result (four-slot ABI) is retained at
[`test/data/zydis_audit_baseline.json`](../data/zydis_audit_baseline.json).
The current packed-token five-slot comparison is published separately at
[`test/data/zydis_audit_pack_result_token.json`](../data/zydis_audit_pack_result_token.json).

### Prerequisites

- A clean Git checkout of Zydis v4.1.1 with its pinned `dependencies/zycore`
  submodule. Installed Zydis packages are deliberately not used: the audit
  needs the internal decoder tree and a test-only trace hook.
- Python 3.10+, CMake, GSL and GTest (the same requirements as the existing
  test build).

The checkout revision and clean state are verified both when CMake configures
the audit and again before the audit publishes reports. A missing checkout,
dirty tree, wrong revision or changed generated table is a setup error (exit
code 2).

### Build and run on Windows

Run from the repository root in an x64 MSVC environment (replace the SDK and
Zydis paths for your machine):

```bat
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
cmake -S . -B build-audit -G Ninja -DCMAKE_BUILD_TYPE=Release ^
      -DCMAKE_PREFIX_PATH=C:/devdrv/usr ^
      -DXENDIZA_BUILD_ZYDIS_AUDIT=ON ^
      -DXENDIZA_ZYDIS_SOURCE_DIR=C:/devdrv/tmp/xendiza-audit/zydis
cmake --build build-audit --target xendiza_diff_harness ^
      xendiza_zydis_reference xendiza_zydis_trace
python test/diff/audit_zydis.py --build-dir build-audit
```

The audit writes its five sorted artifacts to
`build-audit/zydis-audit/`:

- `zydis_inventory.csv` — every candidate form (after proven exclusions)
  with source constraints, witness bytes, outcome, reference and both Xendiza
  API results.
- `coverage.json` — provenance (Zydis/Zycore revisions, Xendiza revision and
  dirty state, profiles, mapping version, seed), outcome totals by mode and
  instruction family, documented exclusions, unresolved forms and negative
  probe summaries.
- `missing.csv` — reference-valid forms that Xendiza rejects.
- `mismatch.csv` — reference-valid forms whose normalized fields differ.
- `coverage.md` — human-readable summary of the same data.

The audit is deterministic: inputs, revisions, settings and seed produce
identical sorted artifacts. Use `--write-baseline <path>` to publish a compact
JSON result at a separate path (keep the historical M0 baseline file intact),
and `--source-dir` / `--harness` to override auto-discovery.

### Capacity behavior

Each decoded result now stores five operand slots plus an operand count (0..5)
in one 64-bit word, so every form in the audit inventory that exposes five
reference operands fits the result token. Forms that would need more than five
operands are rejected at compile time by the descriptor packer and cannot be
stored; the negative probe set confirms that inputs beyond five operand slots
are never reported as successful decoded forms. Unused slots within a valid
word read back as `Operand::noopr` (0), while invalid/failed words report the
invalid operand sentinel.

Exit codes: `0` for a complete measurement (gaps are expected), `1` when any
form is unresolved or the C and C++ APIs diverge, and `2` for setup,
extraction, helper or report-integrity failures. Negative probes are reported
separately from valid-form coverage; false acceptance of an invalid or
truncated input does not change the coverage denominator.

### Tests

The audit-enabled build registers:

```bat
ctest --test-dir build-audit -R xendiza_zydis_audit --output-on-failure
```

- `xendiza_zydis_audit_unit` — table adapter, canonical keys, witness/probe
  generation, normalization, classification, report reconciliation and
  reference-verifier fixtures; it also runs in ordinary builds.
- `xendiza_zydis_audit_helpers` — mode-dependent reference/trace fixtures,
  single-instruction C/C++ harness checks, shared-mnemonic register/memory
  forms, 16/32/64-bit witness widths, five-operand ABI fixture and boundary
  probes.
- `xendiza_zydis_audit_config` — nested configure checks for the default build
  without Zydis and rejection of missing/mismatched reference checkouts.
- `xendiza_zydis_audit_run` — the full audit, including reconciliation.

### Historical M0 baseline (four-slot ABI, pre-packed result token)

- Candidates after documented exclusions: **18977**
  (`legacy-32`: 9006, `long-64`: 9971).
- Outcomes: **4022 matched**, 758 mismatch, 13435 missing, 762
  unrepresentable, 0 API-divergent, 0 unresolved.
- Negative probes: 20322 reference-rejected inputs (1341 reserved-selector,
  18977 truncation, 2 boundary-too-long, 2 boundary-truncated). Xendiza
  accepted 1163 of these inputs.
- At M0 the four-slot ABI could not report all five visible operands of the
  762 unrepresentable forms.

The inventory distinguishes VEX2 (`prefix:c5`, 1316 forms) and VEX3
(`prefix:c4`, 3225 forms). Width exploration also tries both EVEX.B values
when unconstrained, so broadcast and full-width memory forms can share a
definition while retaining separate keys. Normalization version 2 compares
immediate widths exactly, including sign-extended imm8 operands.

Of the 815 excluded branches, two are mandatory-prefix fallbacks for the
register form of `0F 1E`, one per mode. All four primary selections (no
prefix, 66, F3, F2) lead to definitions for every reachable selector there.
An invalid no-prefix child can trigger fallback elsewhere, including the
unprefixed string instructions. Failed witness searches alone never prove
that a branch is unreachable.

### Packed result token comparison (five-slot ABI, current)

- The same 18977 candidate form keys and candidate counts as M0:
  `legacy-32`: 9006, `long-64`: 9971 (after the same 815 excluded branches).
- Outcomes: **4064 matched**, 714 mismatch, 14199 missing, **0
  unrepresentable**, 0 API-divergent, 0 unresolved.
  Per mode: `legacy-32` 1923 matched / 304 mismatch / 6779 missing;
  `long-64` 2141 matched / 410 mismatch / 7420 missing.
- Reconciliation against M0 (all 18977 keys matched one-to-one by form key):
  762 forms previously unrepresentable are now classified missing (the
  five-slot token represents their five visible operands; Xendiza still
  rejects the inputs with length zero); 40 SHLD/SHRD forms and 2 CPUID
  (`0F A2`) forms moved from mismatch to matched; 2 legacy-32 `0xC4`/`0xC5`
  memory forms moved from mismatch to missing. No other outcome transitions
  occurred: matched grew by 42, mismatch fell by 44, missing grew by 764, and
  unrepresentable fell by 762.
- Negative probes are unchanged: 20322 reference-rejected inputs (1341
  reserved-selector, 18977 truncation, 2 boundary-too-long, 2
  boundary-truncated); Xendiza accepted 1163 of these inputs.
- Two independent audit runs produced byte-identical sorted artifacts
  (`coverage.json`, `coverage.md`, `mismatch.csv`, `missing.csv`,
  `zydis_inventory.csv`), confirming determinism. The compact result is stored
  separately in `test/data/zydis_audit_pack_result_token.json`.

## Zydis instruction descriptors (opt-in, test-only)

The descriptor snapshot under `src/generated/zydis/` is generated offline from
the portable pre-merge rule export and deployed tables. It is an isolated,
test-only consumer: normal library builds do not compile it or include the
generator, rule export, Lendiza checkout, or Zydis sources. The private
resolver accepts only mode and input bytes and performs its own selection,
validation and length calculation. It links neither Xendiza's decoder nor
Zydis.

### Export and transfer

Produce the portable export in a separate Lendiza checkout using the pinned
Zydis source:

```bat
python scripts/export_zydis_rules.py --zydis C:/devdrv/tmp/xendiza-audit/zydis ^
    --out build/zydis-export/zydis-rules-v2.jsonl
```

Copy that single JSONL file anywhere outside the Lendiza tree, for example to
`exports/zydis-rules-v2.jsonl`. Xendiza accepts its path through
`XENDIZA_ZYDIS_RULES` or `--rules`; it never discovers a sibling Lendiza
checkout. The build verifies the producer (`lendiza.rules`), schema version,
pinned export digest, revisions, profiles, record references and metadata.
The pinned digest and source revisions live in
`test/diff/generate_zydis_descriptors.py` and are repeated with the file
digests in `test/data/zydis_audit_manifest.json`.

The reviewed input files are:

- `test/data/zydis_descriptor_policy.json` — the exact raw `LEGACY` mnemonic
  allowlist (90 names); canonical aliases never substitute for raw names.
- `test/data/zydis_descriptor_isa_registry.json` — the append-only exact
  ISA-set ID registry shared by both tiers.
- `test/data/zydis_descriptor_constraints.json` and
  `test/data/zydis_descriptor_mapping.json` — reviewed selector constraints
  and path-to-form evidence used to reconcile the export with the M0 audit.

The generated directory contains the resolver header, `descriptor_tables.inc`,
the policy and registry copies, provenance (`descriptor_manifest.json`) and
the upstream license notices. Bulk rules, source-path mappings, exclusion
evidence and verification reports stay in the build directory. To transfer the
snapshot, copy `src/generated/zydis/` verbatim; no generator or Lendiza
checkout is needed to build the library.

### Configure, generate and verify

Configure an audit build with the copied export and the pinned Zydis checkout:

```bat
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
cmake -S . -B build-audit -G Ninja -DCMAKE_BUILD_TYPE=Release ^
      -DXENDIZA_BUILD_ZYDIS_AUDIT=ON ^
      -DXENDIZA_ZYDIS_SOURCE_DIR=C:/devdrv/tmp/xendiza-audit/zydis ^
      -DXENDIZA_ZYDIS_RULES=C:/path/to/exports/zydis-rules-v2.jsonl
cmake --build build-audit --target xendiza_diff_harness ^
      xendiza_zydis_reference xendiza_zydis_trace ^
      xendiza_zydis_descriptor_probe
python test/diff/audit_zydis.py --build-dir build-audit
```

Passing `XENDIZA_ZYDIS_RULES` registers the descriptor CTests. Without it,
normal and audit builds skip them and require no rule export. The read-only
freshness check is the default; only `--write` stages, compile-checks and
runs embedded probes followed by the complete independent descriptor verifier
against the staged files. Use the configured audit build directory containing
the helpers and inventory above. Missing inputs or failed checks stop publication.
The generator backs up every managed file with SHA-256 verification and
restores the complete previous snapshot if publication fails:

```bat
python test/diff/generate_zydis_descriptors.py --rules C:/path/to/exports/zydis-rules-v2.jsonl --build-dir build-audit --check
python test/diff/generate_zydis_descriptors.py --rules C:/path/to/exports/zydis-rules-v2.jsonl --build-dir build-audit --write
```

Run the registered checks:

```bat
ctest --test-dir build-audit -R xendiza_zydis_descriptor --output-on-failure
```

- `xendiza_zydis_descriptor_unit` checks policy exactness, policy-diff
  evidence, metadata diagnostics, selector normalization/dropped selectors,
  Python REX prefix ordering, and injected backup/publication failures.
  A staged 64-bit-only decoder
  fault must block publication without changing the previous snapshot.
- `xendiza_zydis_descriptor_publication` modifies a temporary staged header
  after the smoke probe passes. It requires the independent verifier to
  report the exact header mismatch before publication can begin and compares
  the previous snapshot and manifest byte-for-byte.
- `xendiza_zydis_descriptor_check` regenerates in the build tree and compares
  every managed artifact byte-for-byte without modifying the source tree.
- `xendiza_zydis_descriptor_verify` depends on the full audit run, replays the
  pinned inventory through the independent probe, checks both directions of
  key reconciliation, exact lengths, ISA IDs, tiers, ordered operands,
  rejected negative probes, allowed/required/forbidden EVEX-mask fixtures
  (including register versus memory zeroing), high vector source registers,
  VSIB and reserved source fields, REX ordering and comparison fault guards.
  It also compares 56,381 distinct vector prefix mutations against Zydis,
  checking acceptance, length, exact ISA-only words and isolated errors;
  it writes
  `descriptor-verification.json` and `descriptor-verification-path-evidence.json`.
  The latter covers every one of the 16,901 pre-merge paths: reachable paths
  carry candidate/positive-row evidence, while excluded paths carry the
  longest matched raw selector prefix, exclusion reason and all matching table
  row indices. Missing, duplicate or contradictory evidence fails the check.
- `xendiza_zydis_descriptor_measure` compiles the tiered tables and the
  build-only all-full five-slot control with identical compiler settings and
  checks validation field width and contiguous page offsets through the last
  rule in both tables, and writes the breakdown to `descriptor-footprint.json`.

Measured with MSVC 14.44.35207 (`/O2 /std:c++20 /EHsc`) from the pinned export:
the tiered runtime tables are 401,488 bytes versus 1,488,734 bytes for the
all-full control, saving 1,087,246 bytes. The breakdown is selectors
12,976/78,428, layouts 150/150, leaves 4,540/52,824, rules 337,536/1,122,400,
recipes 8,750/184,884, and pages 37,536/50,048 bytes (tiered/control).
Both variants store 32-bit validation flags. The control uses a 32-bit
page start index to address its 70,150 rules. The tiered table has 21,096
rules and uses a 16-bit index.
Registry files are 150,304/216,360 bytes and are not linked into the resolver.
Compile time was 0.891 s versus 2.500 s, and the control contains no ISA-only
operand recipe.

Expected pinned totals are 18,977 positive rows (16,216 base keys), 20,322
negative probes, zero false successes, 821/8,185 full/ISA-only legacy-32
forms and 973/8,998 full/ISA-only long-64 forms. The native probe is built
from only `descriptor_resolver.hpp` and `descriptor_tables.inc`; it has no
Xendiza or Zydis link dependency. A separate build directory regenerated from
the same inputs must produce byte-identical files.

Xendiza's selector-exclusion inventory has 641 paths, while Lendiza's witness
report separately rejects 1,165 paths. The totals intentionally use different
accounting categories and are not copied from one another. Xendiza excludes
407 MVEX paths that require long mode, 80 address-size selector 2 paths that
require long mode, 76 fixed VEX2-field paths, 43 REX paths that require long
mode, 31 operand-size selector 2 paths that require long mode, 2 unreachable
mandatory-prefix fallbacks and 2 prefix-contradiction paths (641 total).
Lendiza additionally reports witness-search rejections such as 397 fixed-`vl2`
MVEX paths, 116 unselected mandatory-prefix row-0 paths, 19 LOCK semantic
rejections, 24 OSZ=2 paths outside long mode, 74 C5 VEX W-bit paths and other
family-specific cases (1,165 total). The 524-path difference therefore remains
in Xendiza's candidate set and is resolved by independent traversal and
runtime outcomes instead of being silently dropped.

The path evidence sidecar accounts for all 16,901 raw paths: every path has
either independent candidate/positive-row evidence or the longest matched
selector prefix, exclusion reason and every matching raw table-row index.
Missing, duplicate, contradictory or incomplete evidence fails verification.

### Updating the snapshot

A Zydis or Zycore upgrade requires an explicit reviewed change, not a silent
baseline refresh. In the external Lendiza checkout, update and clean the
pinned Zydis source, then regenerate `zydis-rules-v2.jsonl`. Review rule-count
and digest changes, update the pinned revisions and export hash in the
generator and audit manifest, and review selector constraints, ISA registry
assignments and path mappings. ISA and instruction identifiers are
append-only; aliases and tier membership come only from the reviewed policy.
Regenerate the independent raw M0 audit and baseline separately, run
`--write`, then run the descriptor CTests and the full audit comparison. A
changed baseline, unexplained key difference or new metadata gap must be
resolved before publication.

### Production migration boundary

This change publishes the isolated resolver/tables only for verification. It
does not replace Xendiza's public decode API, change the five-slot result
token, remove SSE/AVX operand recipes or alter existing decode outcomes. A
separate follow-up must migrate the C/C++ word layout, tier accessors, error
handling, public tests and affected ISA contracts together, remove superseded
SIMD operand tables, and document that previously supported non-allowlisted
instructions return only length and ISA. Roll out by encoding family with
differential and performance checks; revert the snapshot and tooling together
if needed.

### Follow-up gaps by milestone

| Follow-up | Outstanding tuples | Breakdown |
| --- | ---: | --- |
| M1 descriptor generation / V2 interfaces (operand capacity) | 0 after packed result token | was 762 unrepresentable in M0; now representable and classified missing (remaining decode gap, not capacity) |
| M2 legacy coverage (including 3DNow) | 1533 | 969 missing, 564 mismatch |
| M3 VEX and XOP | 4001 | 3851 missing, 150 mismatch |
| M4 EVEX and AMX (EVEX/MVEX) | 9379 | 9379 missing |
| M5 remaining modes | 0 in the two M0 profiles | 16-bit and non-default decoder-mode branches are documented exclusions |
| M6 performance | not measured by this audit | — |

## Current results (2026-11-04, post add-0f38-0f3a-support)

- 425 streams / 773 expected instructions from 13 files.
- Agreement: **91.9%** of comparable instructions (baseline before the
  three-byte change: 90.7%); Zydis vectors 53/56. Delta drivers: the three-byte
  scope gaps closed — the full CRC32 family (20 vectors incl. the REX.W r64
  forms and the `66 F2` r/m16 halfword form), `66 0F 38` PHADDSW, the no-`F2`
  MOVBE vector, and POPCNT harness naming — now match the external decoders.
- Remaining deltas classify into:
  - **By design** (unit-tested in `test/`): legacy-invalid opcodes in 32-bit
    mode (POP/PUSH segreg, PUSHA/POPA, INTO), MOV CR/DR memory forms (incl.
    the REP-prefixed variants), strict duplicate/mandatory-prefix rejection
    (capstone's `x86-mandatory-prefixes.yaml` expects last-prefix-wins for
    `66`+`F2`/`F3` mixes; xendiza returns undefined-instruction), MMX strict
    rejection (packed-integer opcodes without the mandatory `66h` — incl. the
    `0F 38` SSSE3 rows, which now decode `UNDEFINED_INSTRUCTION` after the
    three-byte dispatch instead of the previous unimplemented marker — and
    MMX-operand variants such as `F2/F3 0F D6` and REX+MMX `0F 6E/7E`),
    F2-prefixed `0F BC/BD` decoded as BSF/BSR (Intel ignores `F2` there;
    capstone expects `LZCNT`/`TZCNT` — xendiza follows the SDM), capstone
    aliasing `66 0F D6` to `MOV` (xendiza reports the SDM mnemonic `MOVQ`),
    string instructions without explicit operands, reserved-NOP forms
    `0F 19-1B/1D` under junk prefixes (capstone reports `NOP`), `AAM` in
    64-bit mode (zydis fuzzer case), and 64-bit near branches keeping
    `rel32` under the `0x66` prefix (Intel ignores the prefix there; see
    below — the sweep-shift consequences of that divergence also surface as
    two error lines inside longer `x86.yaml` CALL/JMP streams).
  - **Scope gaps** (out of the covered capabilities, undefined-instruction):
    VEX/EVEX (zydis EVEX fuzzer case; AVX files excluded entirely), the
    far-jump group (`FF /5`, incl. `REX.W` `m16:64` — capstone/LLVM decode
    it; xendiza does not implement far control transfer yet), ADCX/ADOX
    (`0F 38 F6/F7`, deliberately excluded by the three-byte change and
    pinned undefined by its suite), and the capstone `48 A1` stream quirk
    (expects `imm64` operand naming for `moffs64`).
  - **Known upstream divergence**: capstone's `x86_jcc_mode.yaml` "DEFAULT"
    64-bit vectors expect `0x66`-prefixed Jcc to decode as `rel16`
    (AMD-style). xendiza follows the Intel SDM / Zydis default, where the
    `0x66` prefix is ignored on near branches in 64-bit mode (`rel32`,
    length includes the prefix byte). Zydis calls the capstone behavior
    `ZYDIS_DECODER_MODE_AMD_BRANCHES` and does not enable it by default.
- Three-byte coverage note: the corpus carries `0F 38`/`0F 3A` vectors only
  from `x86-mandatory-prefixes.yaml` (CRC32 prefix forms, MOVBE, PHADDSW
  slot semantics) and `x86_64-encoding.s.yaml` (CRC32 r32/r64 reg+mem).
  The SSSE3/SSE4.1/SSE4.2/AES/PCLMUL rows themselves are covered by the
  GoogleTest suites (`test/test_x86_x64_0f38_0f3a.cpp`) against the SDM
  enumeration rather than external vectors — the bundled Zydis/Capstone
  corpora carry no vectors for them.

## Resolved in fix-operand16-branches-and-aam-aad

The two former "suspected real issues" are fixed and covered by GoogleTest
cases:

1. ~~`66`-prefixed near branches in 64-bit decode as `rel32`~~ — analysis
   showed this is correct Intel behavior (prefix ignored in 64-bit mode);
   the actual defect was the `eAX, imm32` family (`05/0D/…/3D`, `A9`) and
   `PUSH imm32` (`68`) ignoring `0x66` in the 64-bit path. They now decode
   as `ax, imm16` / `imm16` with the shortened length.
2. `AAM`/`AAD` (`D4`/`D5`) now decode in 32-bit mode as `AAM`/`AAD ax,
   imm8` (length 2, truncated buffer → `INSUFFICIENT_BUFFER`) and remain
   `UNDEFINED_INSTRUCTION` in 64-bit mode.

## License note

`third_party/zydis/*` is MIT (see `third_party/zydis/LICENSE`).
`third_party/capstone/*` is BSD-3-Clause; the MC-derived files trace to LLVM
test data (see `third_party/capstone/LICENSE_LLVM.TXT`). Both are compatible
with xendiza's Apache-2.0; keep the license files alongside any data you keep.
