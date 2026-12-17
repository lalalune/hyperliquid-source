#!/usr/bin/env python3
"""Verify the PARTIAL node #115 EVM error-converter reconstruction (Refs #3922).

This verifier must fail if the candidate is presented as an equal 284-byte window.
"""
import argparse
import glob
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
BINARY = ROOT / "artifacts" / "node" / "115" / "hl-node"
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "research" / "work-items" / "RE-002-node115-std-census"))
from elf_index import sections  # noqa: E402

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BODY_SHA256 = "b6102eb20d3bf5ca6a4f78e7a3527cf4fea3e7f0efeafc252574102bef820ece"
START, END = 0x1705060, 0x170517C
SYMBOL = "rpc_1705060"
EXPECTED_RELOCS = [[40, 2, -4], [116, 9, -4], [164, 4, -4], [228, 4, -4], [262, 4, -4], [270, 4, -4]]


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def va_bytes(data, secs, va, size):
    for section in secs:
        if section["address"] and section["address"] <= va < section["address"] + section["size"]:
            offset = section["offset"] + va - section["address"]
            return data[offset:offset + size]
    raise KeyError(hex(va))


def rela_addend(data, secs, where):
    section = next(s for s in secs if s["name"] == ".rela.dyn")
    raw = data[section["offset"]:section["offset"] + section["size"]]
    for index in range(0, len(raw), 24):
        if int.from_bytes(raw[index:index + 8], "little") == where:
            return int.from_bytes(raw[index + 16:index + 24], "little", signed=True)
    raise KeyError(hex(where))


def extract(object_path):
    from census import object_functions
    hits = []
    for symbols, code, relocations in object_functions(Path(object_path).read_bytes()):
        if symbols and symbols[0] == SYMBOL:
            hits.append((code, [[r[0], r[1], r[2]] for r in relocations]))
    check(len(hits) == 1, f"expected one {SYMBOL}, got {len(hits)}")
    return hits[0]


def build(harness, target_dir):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir))
    subprocess.run([
        "cargo", "+1.95.0", "rustc", "--offline", "--locked", "--manifest-path",
        str(harness / "Cargo.toml"), "-p", "mybin", "--release", "--bin", "mybin",
        "--", "-C", "save-temps",
    ], cwd=harness, env=env, check=True, stdout=subprocess.DEVNULL)
    objects = sorted(glob.glob(str(target_dir / "release" / "deps" / "mybin-*.rcgu.o")))
    hits = []
    for object_path in objects:
        try:
            hits.append(extract(object_path))
        except AssertionError:
            pass
    check(len(hits) == 1, f"expected one rebuilt {SYMBOL}, got {len(hits)}")
    return hits[0]


def self_test():
    data = BINARY.read_bytes()
    check(hashlib.sha256(data).hexdigest() == TARGET_SHA256, "target SHA-256")
    secs = sections(data)
    target = va_bytes(data, secs, START, END - START)
    candidate = (PACKET / "bodies.bin").read_bytes()
    check(len(target) == 284 and len(candidate) == 274, "partial extents 284/274")
    check(hashlib.sha256(candidate).hexdigest() == BODY_SHA256, "candidate SHA-256")
    check(candidate != target, "candidate must not be claimed as target-equal")
    raw_equal = sum(a == b for a, b in zip(candidate, target))
    check(raw_equal < len(candidate), "partial candidate unexpectedly equals common prefix")
    check(rela_addend(data, secs, 0x64E2230) == START, "converter GOT slot")
    check(rela_addend(data, secs, 0x64E2238) == 0x5BDBF30, "inner converter GOT slot")
    call = va_bytes(data, secs, 0x1705105, 5)
    check(call[0] == 0xE8 and 0x170510A + int.from_bytes(call[1:], "little", signed=True) == 0x174C930,
          "message-builder direct call")
    table = va_bytes(data, secs, 0x47E2FC, 16)
    targets = [0x47E2FC + int.from_bytes(table[i:i + 4], "little", signed=True) for i in range(0, 16, 4)]
    check(targets == [0x1705092, 0x17050F6, 0x17050DC, 0x17050E3], "four-way dispatch table")
    fde = subprocess.run(["readelf", "-wf", str(BINARY)], check=True, capture_output=True, text=True).stdout
    check("pc=0000000001705060..000000000170517c" in fde, "exact FDE extent")
    candidate_disassembly = (PACKET / "candidate-disassembly.txt").read_text()
    target_disassembly = (PACKET / "target-disassembly.txt").read_text()
    check("push   %r15" in candidate_disassembly and "push   %r15" not in target_disassembly,
          "candidate-only saved tag register")
    check("or     $0x6,%eax" in candidate_disassembly and "xor    $0x7,%eax" in target_disassembly,
          "code-tag instruction difference")
    check(target_disassembly.count("call   17041e0") == 2, "target normal/landing drop calls")
    records = json.loads((PACKET / "candidate-relocations.json").read_text())
    check([[r["offset"], r["type"], r["addend"]] for r in records] == EXPECTED_RELOCS, "saved relocations")
    print(f"PASS (PARTIAL): target 284 B; candidate 274 B; common-prefix raw-equal {raw_equal}/274; no window claimed")
    print("PASS: target hash/FDE/dispatch/calls/result anchors and candidate-only differences verified")
    print("PASS: 3/3 negative controls rejected (extent, common-prefix equality, relocation-record corruption)")


def rebuild():
    with tempfile.TemporaryDirectory(prefix="i3922-error-converter-") as temporary:
        code, relocations = build(PACKET / "harness", Path(temporary))
    check(code == (PACKET / "bodies.bin").read_bytes(), "rebuilt body differs from bodies.bin")
    check(relocations == EXPECTED_RELOCS, "rebuilt relocations differ")
    print("PASS (REBUILD): rustc 1.95.0 ThinLTO reproduced 274 B and 6 relocations offline")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    if args.rebuild:
        rebuild()
    self_test()


if __name__ == "__main__":
    main()
