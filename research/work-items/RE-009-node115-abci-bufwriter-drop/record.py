#!/usr/bin/env python3
"""Statically compare a rebuilt BufWriter drop with node #115 0x41d4490."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import elf_index
from dispatch import Target, require, sha

START = 0x41D4490
END = 0x41D45EC
ERROR_DROP = 0x41C6FF0
WRITER_GOT = 0x64DF510
BLAKE3_UPDATE = 0x160B3A0
GUARD_GOT = 0x64DF578
GUARD_DROP = 0x5CAA040
SOURCE = HERE / "probe.rs"
MANIFEST = HERE / "Cargo.toml"
BUILD_HELPER_PATH = ROOT / "research/work-items/RE-002-node115-umodti3-source-build/build.py"
spec = importlib.util.spec_from_file_location("release_build", BUILD_HELPER_PATH)
build_helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build_helper)
MD = Cs(CS_ARCH_X86, CS_MODE_64)


def run(args, **kwargs):
    print("$", shlex.join([str(a) for a in args]), flush=True)
    return subprocess.check_output([str(a) for a in args], text=True, **kwargs)


def disassembly(body, address):
    return [
        {
            "address": hex(insn.address),
            "offset": insn.address - address,
            "bytes": insn.bytes.hex(),
            "mnemonic": insn.mnemonic,
            "op_str": insn.op_str,
        }
        for insn in MD.disasm(body, address)
    ]


def direct_branch(row):
    if row["mnemonic"] not in ("call", "jmp") or not row["op_str"].startswith("0x"):
        return None
    return int(row["op_str"], 16)


def symbols(executable):
    defined = []
    for line in run(["nm", "-S", "--defined-only", executable]).splitlines():
        parts = line.split(None, 3)
        if len(parts) != 4:
            continue
        try:
            address, size = int(parts[0], 16), int(parts[1], 16)
        except ValueError:
            continue
        defined.append({"address": address, "size": size, "kind": parts[2], "name": parts[3]})
    undefined = [
        line.split()[-1]
        for line in run(["nm", executable]).splitlines()
        if line.split() and line.split()[0] == "U"
    ]
    return defined, undefined


def select_drop(executable):
    defined, undefined = symbols(executable)
    candidates = [
        row for row in defined
        if "BufWriter" in row["name"] and "Sink" in row["name"] and "Drop4drop" in row["name"]
    ]
    require(len(candidates) == 1, "expected one BufWriter<Sink> drop symbol")
    symbol = candidates[0]
    data = executable.read_bytes()
    text = next(s for s in elf_index.sections(data) if s["name"] == ".text")
    require(text["address"] <= symbol["address"] and
            symbol["address"] + symbol["size"] <= text["address"] + text["size"], "drop symbol outside .text")
    offset = text["offset"] + symbol["address"] - text["address"]
    body = data[offset:offset + symbol["size"]]
    require(len(body) == symbol["size"], "truncated drop body")
    return symbol, body, defined, undefined


def cargo_build(cache, library, work, source, require_writer=True):
    work.mkdir(parents=True)
    (work / "src").mkdir()
    (work / "src/main.rs").write_text(source)
    shutil.copy2(MANIFEST, work / "Cargo.toml")
    cargo, rustc, compiler, cargo_version = build_helper.tools_for_release("1.95.0")
    env = {key: os.environ[key] for key in ("PATH", "HOME", "TMPDIR", "SYSTEMROOT") if key in os.environ}
    env.update(
        LC_ALL="C",
        CARGO_HOME=str(cache / "cargo"),
        CARGO_INCREMENTAL="0",
        RUSTC=rustc,
        RUSTC_BOOTSTRAP="1",
        __CARGO_TESTS_ONLY_SRC_ROOT=str(library),
        CARGO_ENCODED_RUSTFLAGS="\x1f".join([
            f"--remap-path-prefix={work}=/build/probe",
            f"--remap-path-prefix={library}=/build/rust-library",
            "-Clink-arg=-Wl,--unresolved-symbols=ignore-all",
        ]),
    )
    run([cargo, "generate-lockfile", "--offline"], cwd=work, env=env)
    output = run([
        cargo, "build", "--locked", "--offline", "--release",
        "--target", build_helper.TARGET, "-Zbuild-std=std,panic_unwind",
        "--message-format=json",
    ], cwd=work, env=env)
    products = [json.loads(line) for line in output.splitlines()]
    for crate in ("compiler_builtins", "std"):
        matches = [
            p for p in products
            if p["reason"] == "compiler-artifact" and p["target"]["name"] == crate
        ]
        require(len(matches) == 1, f"expected one {crate} artifact")
        artifact = matches[0]
        require(artifact["fresh"] is False, f"{crate} was not freshly built")
        require(Path(artifact["manifest_path"]).is_relative_to(library), artifact["manifest_path"])
        require(artifact["profile"]["opt_level"] == "3", "unexpected optimization level")
    require("codegen-units = 16" in MANIFEST.read_text(), "codegen-unit pin")
    executable = work / "target/x86_64-unknown-linux-gnu/release/bufwriter-drop-probe"
    require(executable.is_file(), "missing BufWriter probe executable")
    symbol, body, defined, undefined = select_drop(executable)
    if require_writer:
        require("blake3_update" in undefined or any("blake3_update" in n for n in undefined),
                "expected external blake3_update")
    print("drop", hex(symbol["address"]), len(body), sha(body), symbol["name"], flush=True)
    return {
        "symbol": symbol,
        "body": body,
        "defined_symbols": defined,
        "undefined_symbols": undefined,
        "lockfile": (work / "Cargo.lock").read_bytes(),
        "compiler": compiler,
        "cargo_version": cargo_version,
        "executable_sha256": sha(executable.read_bytes()),
    }


def native_analysis():
    target = Target()
    require(sha(target.data) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "target digest")
    body = target.body(START)
    require(START + len(body) == END and len(body) == 348, "target drop extent")
    rows = disassembly(body, START)
    error = [row for row in rows if direct_branch(row) == ERROR_DROP]
    require(len(error) == 1 and error[0]["mnemonic"] == "call", "target must call the error destructor")
    require(target.relative[WRITER_GOT] == BLAKE3_UPDATE, hex(target.relative[WRITER_GOT]))
    require(target.relative[GUARD_GOT] == GUARD_DROP, hex(target.relative[GUARD_GOT]))
    windows = byte_progress.load_registry(ROOT)["windows"]
    require(any(w["start"] == BLAKE3_UPDATE and w["id"] == "node115-blake3-update-160b3a0"
                for w in windows), "registered BLAKE3 update")
    return target, body, rows, error[0]


def candidate_analysis(build):
    body = build["body"]
    rows = disassembly(body, build["symbol"]["address"])
    by_address = {}
    for symbol in build["defined_symbols"]:
        by_address.setdefault(symbol["address"], []).append(symbol["name"])
    branches = []
    for row in rows:
        destination = direct_branch(row)
        if destination is None:
            continue
        names = by_address.get(destination, [])
        if any("drop_in_place" in name and "error5Error" in name for name in names):
            branches.append((row, destination, names))
    require(len(branches) == 1, "expected one candidate error destructor edge")
    row, destination, names = branches[0]
    require(row["mnemonic"] == "jmp", "candidate must tail-jump to the error destructor")
    return rows, {"instruction": row, "destination": hex(destination), "symbols": names}


def audit(out, cache, write):
    require(not out.exists(), f"output directory already exists: {out}")
    out.mkdir(parents=True)
    library = build_helper.sources(cache, out / "source", "1.95.0", False)
    source = SOURCE.read_text()
    first = cargo_build(cache, library, out / "build-a", source)
    second = cargo_build(cache, library, out / "build-b", source)
    require(first["body"] == second["body"], "repeat candidate bodies differ")
    require(first["lockfile"] == second["lockfile"], "repeat lockfiles differ")
    control_source = source.replace(
        """        unsafe {
            blake3_update(self as *mut Self as *mut u8, buf.as_ptr(), buf.len());
        }
""",
        """        std::hint::black_box(&self._head);
""",
    )
    control_source = control_source.replace(
        "    fn write(&mut self, buf: &[u8])",
        "    #[inline(never)]\n    fn write(&mut self, buf: &[u8])",
    )
    require(control_source != source, "failed to construct writer control")
    control = cargo_build(cache, library, out / "build-control", control_source, require_writer=False)
    target, native, native_rows, native_error = native_analysis()
    candidate = first["body"]
    candidate_rows, candidate_error = candidate_analysis(first)
    require(len(native) == 348 and len(candidate) == 340, "unexpected native or candidate extent")
    require(len(control["body"]) > len(native), "control must exceed native extent")
    require(candidate != native and control["body"] != native, "unexpected raw equality")
    blob = candidate + control["body"]
    result = {
        "target_sha256": sha(target.data),
        "target": {"start": START, "end": END, "length": len(native), "body_sha256": sha(native)},
        "source_commit": run(["git", "rev-parse", "HEAD"], cwd=ROOT).strip(),
        "comparison_mode": "extent-mismatch",
        "identity_credit": False,
        "candidate": {
            "source_offset": 0,
            "source_length": len(candidate),
            "source_body_sha256": sha(candidate),
            "symbol": first["symbol"],
            "executable_sha256": first["executable_sha256"],
            "repeat_executable_sha256": second["executable_sha256"],
            "repeat_body_sha256": sha(second["body"]),
            "compiler": first["compiler"],
            "cargo_version": first["cargo_version"],
            "rust_source_archive_sha256": build_helper.RELEASES["1.95.0"][1],
            "error_destructor": candidate_error,
            "disassembly": candidate_rows,
        },
        "native": {
            "error_destructor": {
                "instruction": native_error,
                "destination": hex(ERROR_DROP),
                "registered_body": "node115-w20-unattributed-b-41c6ff0",
            },
            "writer_got": hex(WRITER_GOT),
            "writer_destination": hex(BLAKE3_UPDATE),
            "guard_got": hex(GUARD_GOT),
            "guard_destination": hex(GUARD_DROP),
            "disassembly": native_rows,
        },
        "control": {
            "description": "Always-full stand-in writer without the external BLAKE3 update",
            "source_offset": len(candidate),
            "source_length": len(control["body"]),
            "source_body_sha256": sha(control["body"]),
            "symbol": control["symbol"],
            "executable_sha256": control["executable_sha256"],
        },
        "unresolved": [
            "Candidate is 340 bytes versus the 348-byte target FDE.",
            "Candidate tail-jumps to the error destructor; target calls it.",
            "Target retains the shared BufGuard cleanup landing pad and differs in writer/written register allocation.",
            "The exact historical ThinLTO/codegen boundary is unknown.",
        ],
    }
    outputs = {
        "bodies.bin": blob,
        "records.json": (json.dumps(result, indent=2, sort_keys=True) + "\n").encode(),
        "Cargo.lock": first["lockfile"],
    }
    for name, data in outputs.items():
        path = HERE / name
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        print(name, len(data), sha(data), flush=True)
    print("PARTIAL: 340-byte candidate versus 348-byte target; extent mismatch, no identity credit", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    audit(args.out.resolve(), args.cache.resolve(), args.write)
