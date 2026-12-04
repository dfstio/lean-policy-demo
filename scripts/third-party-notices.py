#!/usr/bin/env python3
"""Writes THIRD-PARTY-NOTICES.md: the license texts of every crate compiled into the CLI binary.
Usage: python3 scripts/third-party-notices.py [--check] [--target TRIPLE]..."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Iterator, NoReturn

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "THIRD-PARTY-NOTICES.md"
DEFAULT_TARGETS = ("aarch64-apple-darwin", "x86_64-apple-darwin")
CARGO_TIMEOUT_SECS = 300
LICENSE_PREFIXES = ("LICENSE", "LICENCE", "COPYING", "NOTICE", "UNLICENSE", "COPYRIGHT")
SKIP_DIRS = {"tests", "benches", "examples", "target"}
SOURCE_SUFFIXES = (".rs", ".c", ".h", ".S", ".s", ".pl")
MAX_TEXT_BYTES = 512 * 1024
HEADER_LINES = 40
MAX_COPYRIGHT_LINES = 200
# Upstream code that a crate ports without carrying its notice; checked by hand per version.
PORTED = {
    ("zmij", "1.0.23"): "a line-by-line port of Victor Zverovich's C++ zmij "
    "(https://github.com/vitaut/zmij), MIT, \"Copyright (c) 2025 Victor Zverovich\"",
}

MIT_TEXT = """Permission is hereby granted, free of charge, to any person obtaining a copy of this
software and associated documentation files (the "Software"), to deal in the Software
without restriction, including without limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons
to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or
substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED,
INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR
PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE
FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE."""

UNICODE_TEXT = """UNICODE LICENSE V3

COPYRIGHT AND PERMISSION NOTICE

Copyright © 1991-2024 Unicode, Inc.

NOTICE TO USER: Carefully read the following legal agreement. BY
DOWNLOADING, INSTALLING, COPYING OR OTHERWISE USING DATA FILES, AND/OR
SOFTWARE, YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE
TERMS AND CONDITIONS OF THIS AGREEMENT. IF YOU DO NOT AGREE, DO NOT
DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE THE DATA FILES OR SOFTWARE.

Permission is hereby granted, free of charge, to any person obtaining a
copy of data files and any associated documentation (the "Data Files") or
software and any associated documentation (the "Software") to deal in the
Data Files or Software without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, and/or sell
copies of the Data Files or Software, and to permit persons to whom the
Data Files or Software are furnished to do so, provided that either (a)
this copyright and permission notice appear with all copies of the Data
Files or Software, or (b) this copyright and permission notice appear in
associated Documentation.

THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF
THIRD PARTY RIGHTS.

IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS NOTICE
BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL DAMAGES,
OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION,
ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THE DATA
FILES OR SOFTWARE.

Except as contained in this notice, the name of a copyright holder shall
not be used in advertising or otherwise to promote the sale, use or other
dealings in these Data Files or Software without prior written
authorization of the copyright holder."""


def fail(message: str) -> NoReturn:
    print(f"third-party-notices: {message}", file=sys.stderr)
    raise SystemExit(2)


def cargo(*args: str) -> str:
    command = ["cargo", *args, "--locked", "--offline", "--manifest-path", str(ROOT / "Cargo.toml")]
    try:
        done = subprocess.run(
            command, capture_output=True, text=True, timeout=CARGO_TIMEOUT_SECS, check=False
        )
    except FileNotFoundError:
        fail("cargo was not found; install Rust with rustup and put cargo on PATH")
    except subprocess.TimeoutExpired:
        fail(f"cargo {args[0]} did not finish within {CARGO_TIMEOUT_SECS} s")
    if done.returncode != 0:
        fail(f"cargo {args[0]} failed; run `cargo fetch` first\n{done.stderr.strip()}")
    return done.stdout


def packages() -> dict[tuple[str, str], dict]:
    """Every third-party package in Cargo.lock, by name and version."""
    try:
        meta = json.loads(cargo("metadata", "--format-version", "1"))
    except json.JSONDecodeError as error:
        fail(f"cargo metadata printed invalid JSON: {error}")
    members = set(meta["workspace_members"])
    return {(p["name"], p["version"]): p for p in meta["packages"] if p["id"] not in members}


def linked(target: str) -> set[tuple[str, str]]:
    """Name and version of every crate built into the binary for `target`: normal dependencies
    as the build resolves them, without proc-macros, which run only at compile time."""
    tree = cargo("tree", "-e", "normal,no-proc-macro", "--target", target, "--prefix", "none",
                 "--format", "{p}")
    found = set()
    for line in tree.splitlines():
        words = line.split()
        if len(words) >= 2 and words[1].startswith("v"):
            found.add((words[0], words[1][1:]))
    return found


def walk(directory: Path) -> Iterator[Path]:
    """Files of a crate in a fixed order, outside tests, benches, examples and hidden folders."""
    for dirpath, dirnames, filenames in os.walk(directory):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        for name in sorted(filenames):
            yield Path(dirpath) / name


def read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_TEXT_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def license_files(directory: Path) -> list[tuple[str, str]]:
    found = []
    for path in walk(directory):
        if path.name.upper().startswith(LICENSE_PREFIXES):
            text = read_text(path)
            if text is not None and text.strip():
                found.append((path.relative_to(directory).as_posix(), text))
    return sorted(found)


def is_copyright(words: str) -> bool:
    """A copyright statement, such as "Copyright 2015 X" or "Copyright (c) X", not license prose."""
    if not words.lower().startswith("copyright"):
        return False
    rest = words[len("copyright"):].lstrip(" :")
    if rest.upper().startswith("AND "):
        return False
    return rest[:1].isdigit() or rest[:1].isupper() or rest.lower().startswith(("(c)", "©"))


def copyright_lines(directory: Path) -> list[str]:
    """The distinct copyright lines in the headers of a crate's source files, sorted."""
    found: set[str] = set()
    for path in walk(directory):
        text = read_text(path) if path.name.endswith(SOURCE_SUFFIXES) else None
        for line in (text or "").splitlines()[:HEADER_LINES]:
            words = line.strip().lstrip("/*#;!-").strip()
            if is_copyright(words):
                found.add(words)
                if len(found) == MAX_COPYRIGHT_LINES:
                    fail(f"more than {MAX_COPYRIGHT_LINES} copyright lines in {directory}")
    return sorted(found)


def options(expression: str) -> list[str]:
    """The alternatives of a license expression; an AND anywhere makes it one alternative."""
    expression = expression.replace("/", " OR ")
    if " AND " in expression:
        return [expression]
    return [part.strip(" ()") for part in expression.split(" OR ")]


def normalize(text: str) -> str:
    lines = [line.rstrip() for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n")]
    while lines and not lines[0]:
        lines.pop(0)
    while lines and not lines[-1]:
        lines.pop()
    return "\n".join(lines)


def fenced(text: str) -> str:
    longest = run = 0
    for char in text:
        run = run + 1 if char == "`" else 0
        longest = max(longest, run)
    fence = "`" * max(3, longest + 1)
    return f"{fence}text\n{text}\n{fence}"


def title(text: str) -> str:
    first = next((line.strip(" #") for line in text.split("\n") if line.strip(" #")), "text")
    return first if len(first) <= 72 else first[:71] + "…"


def generate(targets: list[str]) -> tuple[str, int]:
    known = packages()
    crates: dict[tuple[str, str], list[str]] = {}
    for target in targets:
        for key in linked(target):
            if key in known:
                crates.setdefault(key, []).append(target)
    rows, bare, sourced, texts = [], [], [], {}
    for name, version in sorted(crates):
        package = known[(name, version)]
        license = package.get("license") or "see its license file"
        built_for = crates[(name, version)]
        where = "all" if len(built_for) == len(targets) else ", ".join(built_for)
        rows.append(f"| {name} | {version} | {license} | {where} |")
        directory = Path(package["manifest_path"]).parent
        files = license_files(directory)
        choices = options(license)
        if not files:
            if "Apache-2.0" not in choices:
                fail(f"{name} {version} ships no license file and has no Apache-2.0 option; "
                     "write its notice by hand")
            bare.append((name, version, license, copyright_lines(directory)))
        elif not {"Apache-2.0", "Unlicense"} & set(choices):
            sourced.append((name, version, license, copyright_lines(directory)))
        for relative, text in files:
            texts.setdefault(normalize(text), []).append(f"{name} {version} (`{relative}`)")

    out = [
        "# Third-party notices",
        "",
        "<!-- Generated by scripts/third-party-notices.py from Cargo.lock; edit the script, "
        "not this file. -->",
        "",
        f"The `lean-policy-demo` CLI binary, built for {' or '.join(targets)}, contains the "
        "Rust crates listed below and the Rust standard library. It contains no Lean code and "
        "no GMP: Lean's toolchain, which depends on GMP, is not part of this repository and is "
        "installed separately by the user (see README.md).",
        "",
        "This repository's own code is under the Apache License 2.0, in [LICENSE](LICENSE). "
        "Anyone who distributes the binary ships `LICENSE` together with this file.",
        "",
        f"## Crates compiled into the binary ({len(rows)})",
        "",
        "| Crate | Version | License (from its Cargo.toml) | Targets |",
        "|---|---|---|---|",
        *rows,
        "",
    ]
    if bare:
        out += ["## Crates that ship no license file", ""]
        for name, version, license, lines in bare:
            who = ("Copyright lines in its sources: " + "; ".join(lines) + ".") if lines else (
                "Its sources carry no copyright line."
            )
            out.append(
                f"- **{name} {version}**, {license}. {who} The Apache License 2.0 text is in "
                "[LICENSE](LICENSE)."
            )
        out.append("")
    if sourced:
        out += [
            "## Copyright lines in crate sources",
            "",
            "For each crate whose license offers neither Apache-2.0 nor the Unlicense, the "
            "distinct copyright lines in the headers of its source files. Its license texts "
            "below apply to them.",
            "",
        ]
        for name, version, license, lines in sourced:
            out.append(f"- **{name} {version}** ({license}):")
            out += [f"  - {line}" for line in lines] or ["  - (no copyright line in its sources)"]
        out.append("")
    ported_names = {name for name, _ in PORTED}
    for name, version in sorted(crates):
        if name in ported_names and (name, version) not in PORTED:
            fail(f"{name} {version} ports upstream code; check its notice and add it to PORTED")
    ported = [(key, PORTED[key]) for key in sorted(crates) if key in PORTED]
    if ported:
        out += ["## Upstream code ported into crates", ""]
        out += [f"- **{name} {version}** is {what}. The MIT license text is below."
                for (name, version), what in ported]
        out.append("")
    out += [
        "## The Rust standard library",
        "",
        "The binary also contains the Rust standard library and `compiler_builtins`, from the "
        "Rust toolchain that built it:",
        "",
        "- `std`, `core`, `alloc` and the parts of their dependencies that are linked: MIT OR "
        "Apache-2.0, copyright The Rust Project Developers (see https://thanks.rust-lang.org);",
        "- the Unicode data tables in `core` (`library/core/src/unicode`): Unicode-3.0, "
        "Copyright © 1991-2024 Unicode, Inc.;",
        "- `compiler_builtins`: MIT AND Apache-2.0 WITH LLVM-exception AND (MIT OR Apache-2.0).",
        "",
        "The Apache License 2.0 text is in [LICENSE](LICENSE); the MIT and Unicode-3.0 texts "
        "follow. The toolchain lists every notice in "
        "`$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html`, with the license "
        "texts in `share/doc/rust/licenses/`; see also "
        "https://github.com/rust-lang/rust/blob/HEAD/COPYRIGHT.",
        "",
        fenced(MIT_TEXT),
        "",
        fenced(UNICODE_TEXT),
        "",
        "## License texts",
        "",
        "Each distinct text appears once, followed by the crates whose package contains it.",
        "",
    ]
    for number, (text, users) in enumerate(texts.items(), start=1):
        out += [f"### {number}. {title(text)}", "", "Used by: " + ", ".join(users) + ".", ""]
        out += [fenced(text), ""]
    return "\n".join(out).rstrip("\n") + "\n", len(rows)


def main() -> int:
    parser = argparse.ArgumentParser(description="Write THIRD-PARTY-NOTICES.md from Cargo.lock.")
    parser.add_argument("--check", action="store_true", help="exit 1 if the file is stale")
    parser.add_argument("--target", action="append", help="target triple; repeatable")
    parser.add_argument("--out", type=Path, default=OUTPUT, help="output file")
    args = parser.parse_args()
    text, count = generate(args.target or list(DEFAULT_TARGETS))
    if args.check:
        try:
            current = args.out.read_text(encoding="utf-8")
        except OSError:
            current = None
        if current != text:
            print(f"{args.out} is missing or stale; run python3 scripts/third-party-notices.py")
            return 1
        print(f"{args.out} is up to date ({count} crates)")
        return 0
    args.out.write_text(text, encoding="utf-8")
    print(f"wrote {args.out} ({count} crates)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
