#!/usr/bin/env python3
"""Measure the generated descriptor tables against the all-full control.

This is a build-only measurement tool.  It never publishes or links the
control into Xendiza.  The tiered tables come from ``Model``; the control comes
from ``MeasurementControlModel``, which expands every path as a full form with
five visible operand slots.  Both are compiled from source with the same
compiler command and optimization flags.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

import generate_zydis_descriptors as generate


TABLE_NAMES = (
    "selectors", "layouts", "leaves", "rules", "recipes", "pages",
)
DISPATCH_TABLES = (
    "banks", "indices", "roots", "edges", "actions", "suffixes", "address",
    "legacy", "variants",
)


def _table_names(header):
    return DISPATCH_TABLES if header == "descriptor_resolver.hpp" else TABLE_NAMES


REGISTRY_NAMES = (
    "descriptor_instruction_registry.json",
    "descriptor_operand_registry.json",
    "descriptor_isa_registry.json",
)


def _symbol(name: str, prefix: str) -> str:
    """Encode an arbitrary symbolic key as a readable C++ identifier."""
    chunks = [prefix]
    for char in name:
        if char.isascii() and (char.isalnum() or char == "_"):
            chunks.append(char)
        else:
            chunks.append(f"_u{ord(char):x}_")
    return "".join(chunks)


def _write_control_header(model, pages, path: Path) -> None:
    declared = []
    lines = [
        "// Build-only all-full measurement control.  Do not publish.",
        "#ifndef XENDIZA_ZYDIS_DESCRIPTOR_CONTROL_TABLES_HPP",
        "#define XENDIZA_ZYDIS_DESCRIPTOR_CONTROL_TABLES_HPP",
        "",
        "#include <cstdint>",
        "",
        "namespace xendiza::zydis_descriptor::control_data {",
        "",
    ]
    instruction_symbols = {}
    for item in model.instruction_registry:
        symbol = _symbol(item["name"], "kNi")
        if symbol in declared:
            raise generate.GenerationError(f"control symbol collision: {symbol}")
        declared.append(symbol)
        instruction_symbols[item["id"]] = symbol
        lines.append(
            f"// instruction {item['name']}\n"
            f"inline constexpr std::uint16_t {symbol} = {item['id']}u;"
        )
    lines.append("")
    isa_symbols = {}
    for item in model.isa_registry["assignments"]:
        symbol = _symbol(item["name"], "kNa")
        if symbol in declared:
            raise generate.GenerationError(f"control symbol collision: {symbol}")
        declared.append(symbol)
        isa_symbols[item["id"]] = symbol
        lines.append(
            f"// isa {item['name']}\n"
            f"inline constexpr std::uint8_t {symbol} = {item['id']}u;"
        )
    lines.append("")
    operand_symbols = {}
    for item in model.operand_registry:
        symbol = _symbol(item["name"], f"kNo{item['id']}_")
        if symbol in declared:
            raise generate.GenerationError(f"control symbol collision: {symbol}")
        declared.append(symbol)
        operand_symbols[item["id"]] = symbol
        lines.append(
            f"// operand {item['id']}: {item['name']}\n"
            f"inline constexpr std::uint16_t {symbol} = {item['id']}u;"
        )
    lines.extend([
        "",
        "struct Selector { std::uint8_t node; std::uint8_t value; };",
        "struct Layout {",
        "    std::uint8_t flags;",
        "    std::uint8_t displacement[3];",
        "    std::uint8_t immediate[6];",
        "};",
        "struct Leaf { std::uint16_t layout; std::uint16_t payload; };",
        "struct Rule {",
        "    std::uint16_t selector_offset;",
        "    std::uint8_t selector_count;",
        "    std::uint16_t leaf;",
        "    std::uint8_t flags;",
        "    std::uint8_t suffix;",
        "    std::uint16_t mnemonic;",
        "    std::uint32_t validation;",
        "};",
        "struct Recipe {",
        "    std::uint16_t instruction;",
        "    std::uint16_t operands[5];",
        "    std::uint8_t isa;",
        "    std::uint8_t operand_count;",
        "};",
        "struct Page {",
        "    std::uint8_t mode;",
        "    std::uint8_t family;",
        "    std::uint8_t map;",
        "    std::uint8_t opcode_count;",
        "    std::uint8_t opcode[3];",
        # The five-slot control has more than 65536 rules across both modes.
        "    std::uint32_t rule_first;",
        "    std::uint16_t rule_count;",
        "};",
        "",
        "inline constexpr Selector kSelectors[] = {",
    ])
    for node, value in model.selectors:
        lines.append(f"    {{ {node}u, {value}u }},")
    lines.extend(["};", "", "inline constexpr Layout kLayouts[] = {"])
    for flags, displacement, immediate in model.layouts:
        lines.append(
            "    { %du, { %s }, { %s } },"
            % (
                flags,
                ", ".join(f"{x}u" for x in displacement),
                ", ".join(f"{x}u" for x in immediate),
            )
        )
    lines.extend(["};", "", "inline constexpr Leaf kLeaves[] = {"])
    for layout, payload in model.leaves:
        lines.append(f"    {{ {layout}u, 0x{payload:04x}u }},")
    lines.extend(["};", "", "inline constexpr Rule kRules[] = {"])
    for rule in model.rule_records:
        flags = (
            (1 if rule["fallback"] else 0)
            | (2 if rule["accepts_lock"] else 0)
            | (4 if rule["protected32"] else 0)
            | (rule["operand_size_map"] << 3)
        )
        lines.append(
            "    { %du, %du, %du, %du, %du, %du, %du },"
            % (
                rule["selector_offset"], rule["selector_count"],
                rule["leaf"], flags, rule["suffix"], rule["mnemonic"],
                rule["validation"],
            )
        )
    lines.extend(["};", "", "inline constexpr Recipe kRecipes[] = {"])
    for index, recipe in enumerate(model.recipes):
        symbols = [
            operand_symbols[identifier] for identifier in recipe["operands"]
        ]
        symbols.extend(["0u"] * (5 - len(symbols)))
        lines.append(
            f"    // {index}: {recipe['instruction']} "
            f"[{', '.join(recipe['operand_names'])}]"
        )
        lines.append(
            "    { %s, { %s }, %s, %du },"
            % (
                instruction_symbols[recipe["instruction"]],
                ", ".join(symbols),
                isa_symbols[recipe["isa"]],
                len(recipe["operands"]),
            )
        )
    lines.extend([
        "};",
        "",
        "inline constexpr Page kPages[] = {",
    ])
    for page in pages:
        lines.append(
            "    { %du, %du, %du, %du, { %s }, %du, %du },"
            % (
                page["mode"], page["family"], page["map"],
                len(page["opcodes"]),
                ", ".join(f"{x}u" for x in page["opcodes"]),
                page["rule_first"], page["rule_count"],
            )
        )
    lines.extend([
        "};",
        "",
        "} // namespace xendiza::zydis_descriptor::control_data",
        "",
        "#endif",
        "",
    ])
    path.write_text("\n".join(lines), encoding="utf-8", newline="\n")


def _write_registry_files(model, directory: Path) -> None:
    generate.write_json(directory / REGISTRY_NAMES[0], {
        "schema": 1,
        "assignments": model.instruction_registry,
    })
    generate.write_json(directory / REGISTRY_NAMES[1], {
        "schema": 1,
        "assignments": model.operand_registry,
    })
    generate.write_json(directory / REGISTRY_NAMES[2], model.isa_registry)


def _compile_probe(source: Path, executable: Path, compiler: str,
                   include: Path, output_dir: Path) -> None:
    environment = _compiler_environment(compiler)
    if Path(compiler).name.lower() in ("cl", "cl.exe"):
        command = [
            compiler, "/nologo", "/std:c++20", "/O2", "/EHsc",
            f"/I{include}", f"/Fe:{executable}", str(source),
        ]
    else:
        command = [
            compiler, "-std=c++20", "-O2", "-I", str(include),
            str(source), "-o", str(executable),
        ]
    result = subprocess.run(
        command, cwd=output_dir, capture_output=True, text=True,
        env=environment,
    )
    if result.returncode:
        raise generate.GenerationError(
            f"measurement probe compile failed: {' '.join(command)}\n"
            f"{result.stdout}{result.stderr}"
        )


def _compile_table(source: Path, object_file: Path, compiler: str,
                   include: Path, output_dir: Path) -> float:
    environment = _compiler_environment(compiler)
    if Path(compiler).name.lower() in ("cl", "cl.exe"):
        command = [
            compiler, "/nologo", "/std:c++20", "/O2", "/EHsc", "/c",
            f"/I{include}", f"/Fo{object_file}", str(source),
        ]
    else:
        command = [
            compiler, "-std=c++20", "-O2", "-c", "-I", str(include),
            str(source), "-o", str(object_file),
        ]
    started = time.monotonic()
    result = subprocess.run(
        command, cwd=output_dir, capture_output=True, text=True,
        env=environment,
    )
    elapsed = time.monotonic() - started
    if result.returncode:
        raise generate.GenerationError(
            f"measurement table compile failed: {' '.join(command)}\n"
            f"{result.stdout}{result.stderr}"
        )
    return elapsed


def _compiler_environment(compiler: str) -> dict[str, str] | None:
    """Supply Visual Studio SDK include/library paths outside a dev prompt."""
    if Path(compiler).name.lower() not in ("cl", "cl.exe"):
        return None
    environment = os.environ.copy()
    toolchain = Path(compiler).resolve().parents[3]
    include = toolchain / "include"
    library = toolchain / "lib" / "x64"
    sdk_root = Path(
        environment.get(
            "WindowsSdkDir", "C:/Program Files (x86)/Windows Kits/10",
        )
    )
    versions = sorted(
        (path for path in (sdk_root / "Include").iterdir()
         if path.is_dir() and path.name[:1].isdigit()),
        key=lambda path: tuple(int(part) for part in path.name.split(".")),
    )
    if not versions:
        raise generate.GenerationError("Windows SDK include directory not found")
    version = versions[-1].name
    includes = [
        include,
        sdk_root / "Include" / version / "ucrt",
        sdk_root / "Include" / version / "shared",
        sdk_root / "Include" / version / "um",
    ]
    libraries = [
        library,
        sdk_root / "Lib" / version / "ucrt" / "x64",
        sdk_root / "Lib" / version / "um" / "x64",
    ]
    environment["INCLUDE"] = os.pathsep.join(
        [str(path) for path in includes]
        + ([environment["INCLUDE"]] if environment.get("INCLUDE") else [])
    )
    environment["LIB"] = os.pathsep.join(
        [str(path) for path in libraries]
        + ([environment["LIB"]] if environment.get("LIB") else [])
    )
    return environment


def _size_probe(namespace: str, header: str, source: Path,
                executable: Path, compiler: str, include: Path,
                work: Path) -> dict[str, int]:
    fields = []
    for name in _table_names(header):
        fields.append(
            f'    std::printf("table_{name} %zu\\n", '
            f"sizeof({namespace}::k{name.capitalize()}));\n"
            f'    std::printf("struct_{name} %zu\\n", '
            f"sizeof({namespace}::k{name.capitalize()}[0]));"
        )
    source.write_text(
        "#include <cstdio>\n"
        # Review the source page ranges here. The production anchors below
        # are compiled without the audit tables and count only dispatch data.
        "#define XENDIZA_ZYDIS_DESCRIPTOR_AUDIT 1\n"
        f'#include "{header}"\n'
        f"using namespace {namespace};\n"
        "static_assert(sizeof(Rule::validation) >= 4, \"validation flags truncated\");\n"
        "constexpr bool pages_cover_rules() {\n"
        "    std::size_t next = 0;\n"
        "    for (const auto& page : kPages) {\n"
        "        if (page.rule_first != next) return false;\n"
        "        next += page.rule_count;\n"
        "    }\n"
        "    return next == sizeof(kRules) / sizeof(kRules[0]);\n"
        "}\n"
        "static_assert(pages_cover_rules(), \"invalid or truncated page offsets\");\n"
        'int main() {\n    std::printf("rule_size %zu\\n", sizeof(Rule));\n'
        + "\n".join(fields) + "\n    return 0;\n}\n",
        encoding="utf-8", newline="\n",
    )
    _compile_probe(source, executable, compiler, include, work)
    run = subprocess.run(
        [str(executable)], cwd=work, capture_output=True, text=True,
    )
    if run.returncode:
        raise generate.GenerationError(
            f"measurement size probe failed: {run.stdout}{run.stderr}"
        )
    sizes = {}
    for line in run.stdout.splitlines():
        key, value = line.split()
        sizes[key] = int(value)
    expected = {
        f"{kind}_{name}"
        for kind in ("table", "struct")
        for name in _table_names(header)
    }
    if set(sizes) != expected | {"rule_size"}:
        raise generate.GenerationError("incomplete measurement size report")
    return sizes


def _compile_measured_tables(directory: Path, compiler: str,
                             include: Path, header: str,
                             namespace: str) -> tuple[float, list[str], Path]:
    table = directory / "table_anchors.cpp"
    table.write_text(
        f'#include "{header}"\n'
        "extern \"C\" const void* const xendiza_table_anchors[] = {\n"
        + ",\n".join(
            f"    {namespace}::k{name.capitalize()}"
            for name in _table_names(header)
        )
        + "\n};\n",
        encoding="utf-8", newline="\n",
    )
    object_file = directory / "table_anchors.obj"
    seconds = _compile_table(
        table, object_file, compiler, include, directory,
    )
    return seconds, [compiler], object_file


def _counts(model) -> dict[str, int]:
    return {
        "selectors": len(model.selectors),
        "layouts": len(model.layouts),
        "leaves": len(model.leaves),
        "rules": len(model.rule_records),
        "recipes": len(model.recipes),
        "pages": len(model.rules_by_page),
    }


def _pages(model) -> list[dict]:
    pages = []
    cursor = 0
    for key, paths in sorted(model.rules_by_page.items()):
        mode, family, mapping, opcodes = key
        pages.append({
            "mode": mode,
            "family": family,
            "map": mapping,
            "opcodes": tuple(opcodes),
            "rule_first": cursor,
            "rule_count": len(paths),
        })
        cursor += len(paths)
    return pages


def _measure(model, actual_output: Path | None, compiler: str,
             work: Path, tag: str, control_header: bool) -> dict:
    if control_header:
        include = work
        header = "control_tables.hpp"
        namespace = "xendiza::zydis_descriptor::control_data"
    else:
        include = generate.DEFAULT_OUTPUT
        header = "descriptor_resolver.hpp"
        namespace = "xendiza::zydis_descriptor::data"
    directory = work / tag
    directory.mkdir(parents=True, exist_ok=True)
    seconds, command, _ = _compile_measured_tables(
        directory, compiler, include, header, namespace,
    )
    sizes = _size_probe(
        namespace, header, directory / "sizeof_tables.cpp",
        directory / "sizeof_tables.exe", compiler, include, directory,
    )
    byte_sizes = {name: sizes[f"struct_{name}"] for name in _table_names(header)}
    byte_counts = {name: sizes[f"table_{name}"] for name in _table_names(header)}
    registry_dir = directory / "registries"
    registry_dir.mkdir()
    _write_registry_files(model, registry_dir)
    if actual_output is not None:
        registry_files = {
            name: (actual_output / name).stat().st_size
            for name in REGISTRY_NAMES
        }
    else:
        registry_files = {
            name: (registry_dir / name).stat().st_size
            for name in REGISTRY_NAMES
        }
    return {
        "counts": _counts(model),
        "struct_bytes": byte_sizes,
        "source_rule_bytes": sizes["rule_size"],
        "table_bytes": byte_counts,
        "runtime_table_bytes": sum(byte_counts.values()),
        "registry_file_bytes": registry_files,
        "compile_seconds": round(seconds, 3),
        "compiler": command[0],
    }


def measure(rules_path: Path, compiler: str) -> dict:
    rules, constraints, policy, raw_policy, canonical, isa, instructions = (
        generate.load_inputs(rules_path)
    )
    actual = generate.Model(
        rules, constraints, policy, raw_policy, canonical, isa, instructions,
        max_visible=3, measurement_control=False,
    )
    control = generate.MeasurementControlModel(
        rules, constraints, policy, raw_policy, canonical, isa, instructions,
    )
    if max(len(recipe["operands"]) for recipe in control.recipes) != 5:
        raise generate.GenerationError(
            "all-full control did not exercise five operand slots"
        )
    if max(len(recipe["operands"]) for recipe in actual.recipes) > 3:
        raise generate.GenerationError("tiered recipes exceed three slots")
    # Every ISA-only leaf must fit the 15-bit ISA namespace, and no ISA-only
    # leaf may reference a full recipe payload.
    actual_isa_leaves = sum(
        1 for _, payload in actual.leaves if not payload & 0x8000)
    for _, payload in actual.leaves:
        if payload & 0x8000 and (payload & 0x7FFF) >= len(actual.recipes):
            raise generate.GenerationError("full leaf recipe index overflow")
    with tempfile.TemporaryDirectory(prefix="xendiza-zydis-footprint-") as raw:
        work = Path(raw)
        _write_control_header(
            control, _pages(control), work / "control_tables.hpp")
        actual_report = _measure(
            actual, generate.DEFAULT_OUTPUT, compiler, work, "tiered", False,
        )
        control_report = _measure(
            control, None, compiler, work, "control", True,
        )
    if actual_report["source_rule_bytes"] != control_report["source_rule_bytes"]:
        raise generate.GenerationError("control rule layout differs from the tiered table")
    delta = (control_report["runtime_table_bytes"]
             - actual_report["runtime_table_bytes"])
    report = {
        "schema": 1,
        "rules_sha256": generate.sha(rules_path),
        "compiler": {
            "executable": compiler,
            "flags": (
                ["/nologo", "/std:c++20", "/O2", "/EHsc"]
                if Path(compiler).name.lower() in ("cl", "cl.exe")
                else ["-std=c++20", "-O2"]
            ),
        },
        "tiered": actual_report,
        "all_full_control": control_report,
        "tiered_isa_only_leaves": actual_isa_leaves,
        "control_has_isa_only_recipe": False,
        "runtime_table_bytes_saved": delta,
        "tiered_is_smaller": delta > 0,
        "note": (
            "Runtime table bytes are sizeof(array) products from the compiler. "
            "Registry file bytes are serialized audit mappings and are not "
            "linked into the resolver."
        ),
    }
    if delta <= 0:
        raise generate.GenerationError("tiered tables are not smaller than control")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rules", required=True, type=Path)
    parser.add_argument("--compiler", required=True)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    report = measure(args.rules, args.compiler)
    generate.write_json(args.out, report)
    actual = report["tiered"]["runtime_table_bytes"]
    control = report["all_full_control"]["runtime_table_bytes"]
    print(
        f"tiered_runtime_table_bytes={actual} "
        f"all_full_control_runtime_table_bytes={control} "
        f"saved={report['runtime_table_bytes_saved']} "
        f"tiered_compile_seconds={report['tiered']['compile_seconds']} "
        f"control_compile_seconds="
        f"{report['all_full_control']['compile_seconds']}"
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except generate.GenerationError as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)
