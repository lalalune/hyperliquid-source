"""Build only independently authored Rust. The captured image is never linked or run."""

import subprocess as sp
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/unwind_compare_115.py").is_file())
DEPS = ROOT / "research/work-items/RE-011-i3922-evm-rpc-server-macro"
SOURCES = ("api.rs", "receipt.rs", "evm_rpc/src/evm_store.rs", "evm_rpc/src/evm_rpc.rs")
FLAGS = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes"]


def positioned(text):
    """Align only whitespace to reproduce caller and panic Location records."""
    lines, mark = [], None
    for line in text.splitlines():
        if line.startswith("// @115 "):
            _, _, numbers, word = line.split()
            mark = [int(n) for n in numbers.split(":")], word
            continue
        if mark:
            (n, col), word = mark
            pad = col - 1 - line.index(word)
            if pad < 0 or len(lines) >= n:
                raise ValueError(f"cannot position {word} at {n}:{col}")
            lines.extend([""] * (n - 1 - len(lines)))
            line = " " * pad + line
            mark = None
        lines.append(line)
    if mark:
        raise ValueError("unresolved location")
    return "\n".join(lines) + "\n"


def dependencies(target):
    sp.run(
        [
            "cargo",
            "+1.95.0",
            "build",
            "--release",
            "--lib",
            "--locked",
            "--offline",
            "--manifest-path",
            DEPS / "Cargo.toml",
            "--target-dir",
            target,
            "-j2",
        ],
        check=True,
    )
    return target / "release/deps"


def compile_objects(work, deps, change=None):
    work.mkdir(parents=True, exist_ok=True)
    for name in SOURCES:
        out = work / name
        out.parent.mkdir(exist_ok=True, parents=True)
        source = (HERE / name).read_text(encoding="utf-8")
        if change and change[0] == name:
            _, old, new = change
            if source.count(old) != 1:
                raise ValueError("source control must replace exactly one expression")
            source = source.replace(old, new)
        out.write_text(positioned(source), encoding="utf-8")

    def run(file, libraries, flags):
        cmd = [*FLAGS, "-L", f"dependency={deps}"]
        for crate in libraries:
            (lib,) = deps.glob(f"lib{crate}-*.rlib")
            cmd.extend(["--extern", f"{crate}={lib}"])
        sp.run([*cmd, *flags, file], cwd=work, check=True)

    run(
        "api.rs",
        [
            "alloy_consensus",
            "alloy_primitives",
            "alloy_rpc_types_eth",
            "jsonrpsee_types",
        ],
        ["--crate-type=rlib", "-Cembed-bitcode=yes", "-Ccodegen-units=16"],
    )
    run(
        "receipt.rs",
        ["alloy_eips", "once_cell", "bytes", "tikv_jemallocator"],
        [
            "--extern",
            "api=libapi.rlib",
            "-Clto=thin",
            "-Csave-temps",
            "-Clinker=true",
            "-Ccodegen-units=2",
        ],
    )
    return sorted(work.glob("receipt.receipt*.rcgu.o"))
