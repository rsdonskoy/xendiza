#!/usr/bin/env python3
"""Configure-level tests for the opt-in Zydis audit build."""

from __future__ import annotations

import argparse
import glob
import os
import subprocess
import sys
import tempfile
from pathlib import Path

SKIP = 77


def _find_vcvars() -> Path | None:
    candidates: list[str] = []
    env_dir = os.environ.get("VSINSTALLDIR")
    if env_dir:
        candidates.append(
            str(Path(env_dir) / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"))
    for pattern in (
        r"C:\Program Files\Microsoft Visual Studio\*\*\VC\Auxiliary\Build\vcvars64.bat",
        r"C:\Program Files (x86)\Microsoft Visual Studio\*\*\VC\Auxiliary\Build\vcvars64.bat",
    ):
        candidates.extend(glob.glob(pattern))
    for candidate in candidates:
        path = Path(candidate)
        if path.is_file():
            return path
    return None


class Runner:
    def __init__(self, temp: Path, cmake: str) -> None:
        self.temp = temp
        self.counter = 0
        self.cmake = cmake
        self.use_vcvars = (
            os.name == "nt"
            and not (os.environ.get("INCLUDE") and os.environ.get("LIB"))
        )
        self.vcvars = _find_vcvars() if self.use_vcvars else None
        if self.use_vcvars and self.vcvars is None:
            raise RuntimeError("no MSVC developer environment found")

    def run(self, args: list[str], timeout: int = 900):
        if self.vcvars is not None:
            self.counter += 1
            batch = self.temp / f"run-{self.counter}.bat"
            command = subprocess.list2cmdline([self.cmake, *args])
            batch.write_text(
                "@echo off\r\n"
                f'call "{self.vcvars}" >nul\r\n'
                f"{command}\r\n"
                "exit /b %ERRORLEVEL%\r\n",
                encoding="utf-8",
            )
            return subprocess.run(
                ["cmd", "/c", str(batch)],
                capture_output=True, text=True, encoding="utf-8",
                errors="replace", timeout=timeout,
            )
        return subprocess.run(
            [self.cmake, *args],
            capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=timeout,
        )


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True, text=True, encoding="utf-8", check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr)
    return result.stdout.strip()


def _fake_reference_source(root: Path) -> Path:
    source = root / "zydis"
    source.mkdir(parents=True)
    _git(source, "init", "-q")
    _git(source, "config", "user.email", "audit@example.invalid")
    _git(source, "config", "user.name", "Audit Test")
    _git(source, "config", "commit.gpgsign", "false")
    (source / ".gitignore").write_text("dependencies/\n", encoding="utf-8")
    generated = source / "src" / "Generated"
    generated.mkdir(parents=True)
    for name in ("DecoderTables.inc", "InstructionDefinitions.inc",
                 "InstructionEncodings.inc"):
        (generated / name).write_text("fixture\n", encoding="utf-8")
    _git(source, "add", "-A")
    _git(source, "commit", "-q", "-m", "initial")
    zycore = source / "dependencies" / "zycore"
    zycore.mkdir(parents=True)
    _git(zycore, "init", "-q")
    _git(zycore, "config", "user.email", "audit@example.invalid")
    _git(zycore, "config", "user.name", "Audit Test")
    _git(zycore, "config", "commit.gpgsign", "false")
    (zycore / "LICENSE").write_text("fixture\n", encoding="utf-8")
    _git(zycore, "add", "-A")
    _git(zycore, "commit", "-q", "-m", "initial")
    return source


def _common_configure_args(config: argparse.Namespace) -> list[str]:
    args: list[str] = []
    if config.generator:
        args.extend(["-G", config.generator])
    if config.generator_platform:
        args.extend(["-A", config.generator_platform])
    if config.make_program:
        args.append(f"-DCMAKE_MAKE_PROGRAM={config.make_program}")
    if config.prefix_path:
        args.append(f"-DCMAKE_PREFIX_PATH={config.prefix_path}")
    if config.gsl_dir:
        args.append(f"-DMicrosoft.GSL_DIR={config.gsl_dir}")
    if config.gtest_dir:
        args.append(f"-DGTest_DIR={config.gtest_dir}")
    args.append("-DCMAKE_BUILD_TYPE=Release")
    return args


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", required=True, type=Path)
    parser.add_argument("--cmake", default="cmake")
    parser.add_argument("--prefix-path", default="")
    parser.add_argument("--gsl-dir", default="")
    parser.add_argument("--gtest-dir", default="")
    parser.add_argument("--generator", default="")
    parser.add_argument("--generator-platform", default="")
    parser.add_argument("--make-program", default="")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp_text:
        temp = Path(temp_text)
        try:
            runner = Runner(temp, args.cmake)
        except RuntimeError as exc:
            print(f"skipped: {exc}")
            return SKIP

        common = _common_configure_args(args)
        default_build = temp / "default"
        result = runner.run(
            ["-S", str(args.repo_root), "-B", str(default_build), *common])
        if result.returncode != 0:
            print(result.stdout)
            print(result.stderr, file=sys.stderr)
            return 1
        cache = (default_build / "CMakeCache.txt").read_text(encoding="utf-8")
        if "XENDIZA_BUILD_ZYDIS_AUDIT:BOOL=OFF" not in cache:
            print("error: default configure did not leave the audit disabled",
                  file=sys.stderr)
            return 1
        ninja = default_build / "build.ninja"
        if ninja.is_file():
            if "xendiza_zydis_reference" in ninja.read_text(encoding="utf-8"):
                print("error: default build system contains audit targets",
                      file=sys.stderr)
                return 1
        else:
            for path in default_build.rglob("xendiza_zydis_*"):
                if path.is_file() and path.suffix in (".vcxproj", ".sln"):
                    print("error: default build system contains audit targets",
                          file=sys.stderr)
                    return 1

        build_args = ["--build", str(default_build), "--target", "xendiza"]
        if "Visual Studio" in args.generator or "Multi-Config" in args.generator:
            build_args.extend(["--config", "Release"])
        result = runner.run(build_args, timeout=1200)
        if result.returncode != 0:
            print(result.stdout)
            print(result.stderr, file=sys.stderr)
            print("error: default xendiza target failed to build without Zydis",
                  file=sys.stderr)
            return 1

        missing_build = temp / "missing-source"
        missing = temp / "does-not-exist"
        result = runner.run([
            "-S", str(args.repo_root), "-B", str(missing_build), *common,
            "-DXENDIZA_BUILD_ZYDIS_AUDIT=ON",
            f"-DXENDIZA_ZYDIS_SOURCE_DIR={missing}",
        ])
        output = result.stdout + result.stderr
        if result.returncode == 0 or "Pinned Zydis reference check failed" not in output:
            print(result.stdout)
            print(result.stderr, file=sys.stderr)
            print("error: missing source was not rejected by CMake configure",
                  file=sys.stderr)
            return 1

        fake = _fake_reference_source(temp)
        mismatch_build = temp / "mismatch-source"
        result = runner.run([
            "-S", str(args.repo_root), "-B", str(mismatch_build), *common,
            "-DXENDIZA_BUILD_ZYDIS_AUDIT=ON",
            f"-DXENDIZA_ZYDIS_SOURCE_DIR={fake}",
        ])
        output = result.stdout + result.stderr
        if (result.returncode == 0
                or "Pinned Zydis reference check failed" not in output
                or "revision mismatch" not in output):
            print(result.stdout)
            print(result.stderr, file=sys.stderr)
            print("error: mismatched revision was not rejected by CMake configure",
                  file=sys.stderr)
            return 1
    print("default build without Zydis and audit source checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
