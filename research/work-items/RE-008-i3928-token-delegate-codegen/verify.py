#!/usr/bin/env python3
"""Static, deterministic check of the RE-008 TokenDelegate codegen probe.

The captured executable is read but never executed. This packet deliberately
reports an extent mismatch; it does not create a byte-window registration.
"""
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import fde_extents  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x2C68BB0, 0x2C68E80
FLAGS = [
    "--edition=2024", "--crate-type=rlib", "--crate-name=token_delegate_probe",
    "-C", "opt-level=3", "-C", "overflow-checks=yes", "--emit=obj",
]
SLOTS = {
    0x64E7E70: 0x3C34FD0,
    0x64E7E78: 0x3C3A0B0,
    0x64E7E80: 0x46F40B0,
    0x64E7E88: 0x3D66200,
}
PINS = {
    0x2C68BC4: "8b8680000000",             # native-token word load
    0x2C68BCA: "66c74424200a01",         # prebuilt 0x10a result tag
    0x2C68BF4: "400fb6c5",               # widen kind before zero test
    0x2C68C61: "410fb6959a0b0000",       # chain load
    0x2C68C80: "889424dc000000",         # chain at Action + 0x4c
    0x2C68CD4: "488d942490000000",       # Action stack pointer in rdx
    0x2C68CDC: "ff158ef18703",           # DELEGATE slot
    0x2C68D79: "ff15f9f08703",           # REGISTRATION_TIME slot
    0x2C68DA5: "ff15d5f08703",           # CHAIN_SET slot
    0x2C68DB1: "e8ba3b7dff",             # direct set search
    0x2C68E38: "f30f7e0518027ffd",       # 365.25-day binary64 constant
    0x2C68E40: "ff1542f08703",           # DEADLINE slot
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def va_off(data, va):
    phoff = struct.unpack_from("<Q", data, 0x20)[0]
    phnum = struct.unpack_from("<H", data, 0x38)[0]
    for i in range(phnum):
        p = struct.unpack_from("<IIQQQQQQ", data, phoff + i * 56)
        if p[0] == 1 and p[3] <= va < p[3] + p[5]:
            return va - p[3] + p[2]
    raise KeyError(hex(va))


def rel32(data, va):
    return va + 5 + struct.unpack_from("<i", data, va_off(data, va) + 1)[0]


def target_observations(data):
    assert digest(data) == SHA256
    fdes = {r["start"]: r["end"] for r in fde_extents(data)[1]}
    assert fdes[START] == END
    for va, hex_bytes in PINS.items():
        want = bytes.fromhex(hex_bytes)
        assert data[va_off(data, va):va_off(data, va) + len(want)] == want, hex(va)
    assert rel32(data, 0x2C68BEA) == 0x2C94F00
    assert rel32(data, 0x2C68DB1) == 0x243C970
    rela = subprocess.run(["readelf", "-rW", str(TARGET)], check=True,
                          capture_output=True, text=True).stdout
    slot_rows = {}
    for slot, target in SLOTS.items():
        rows = [line.split() for line in rela.splitlines()
                if line.lower().startswith(f"{slot:016x}")]
        assert len(rows) == 1 and rows[0][2] == "R_X86_64_RELATIVE"
        assert int(rows[0][-1], 16) == target
        slot_rows[hex(slot)] = hex(target)
    assert data[va_off(data, 0x459058):va_off(data, 0x459058) + 8].hex() == "000000007e187e41"
    return {
        "fde": [hex(START), hex(END)],
        "size": END - START,
        "target_body_sha256": digest(data[va_off(data, START):va_off(data, END)]),
        "slots": slot_rows,
        "action": {"mode": 0, "mode_payload": 8, "amount": 16, "time": 24,
                   "user": 36, "validator": 56, "chain": 76, "stack_allocation": 80},
        "result": {"size": 112, "alignment": 16, "ok_tag": "0x1a2"},
    }


def build(directory):
    obj = directory / "candidate.o"
    subprocess.run(["rustc", "+1.95.0", *FLAGS, str(HERE / "candidate.rs"),
                    "-o", str(obj)], check=True, capture_output=True)
    body = directory / "candidate.bin"
    subprocess.run(["objcopy", "-O", "binary", "-j", ".text.token_delegate",
                    str(obj), str(body)], check=True)
    rels = subprocess.run(["objdump", "-r", "-j", ".text.token_delegate", str(obj)],
                          check=True, capture_output=True, text=True).stdout
    disasm = subprocess.run(["objdump", "-dr", "-j", ".text.token_delegate", str(obj)],
                            check=True, capture_output=True, text=True).stdout
    # Temporary directory names are transport details, not build outputs.
    rels = rels.replace(str(obj), "candidate.o")
    disasm = disasm.replace(str(obj), "candidate.o")
    disasm = "\n".join(line.rstrip() for line in disasm.splitlines()) + "\n"
    rows = []
    for line in rels.splitlines():
        m = re.match(r"([0-9a-f]{16}) (R_X86_64_\S+)\s+(\S+)$", line.strip())
        if m:
            rows.append({"offset": int(m.group(1), 16), "kind": m.group(2),
                         "symbol_addend": m.group(3)})
    return body.read_bytes(), rels, disasm, rows


def main():
    data = TARGET.read_bytes()
    observations = target_observations(data)
    target = data[va_off(data, START):va_off(data, END)]
    # Negative control: every target pin is checked, and changing one pinned byte
    # must make target_observations fail.
    changed = bytearray(data)
    changed[va_off(data, 0x2C68C80)] ^= 1
    try:
        target_observations(changed)
    except AssertionError:
        pass
    else:
        raise AssertionError("corrupted chain-packing anchor was accepted")
    with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
        code, rels, disasm, relocations = build(Path(first))
        repeat, repeat_rels, _, _ = build(Path(second))
    assert code == repeat and rels == repeat_rels, "non-deterministic rebuild"
    assert code != target and len(code) != len(target)
    prefix = next((i for i, (a, b) in enumerate(zip(code, target)) if a != b),
                  min(len(code), len(target)))
    report = {
        "work_item": HERE.name,
        "issue": 3928,
        "target": "artifacts/node/115/hl-node",
        "target_sha256": SHA256,
        "compiler": subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
        "build": ["rustc", "+1.95.0", *FLAGS, "candidate.rs"],
        "source_sha256": digest((HERE / "candidate.rs").read_bytes()),
        "observations": observations,
        "candidate": {
            "source_size": len(code), "target_size": len(target),
            "comparison_mode": "extent-mismatch", "registered": False,
            "source_body_sha256": digest(code), "raw_equal_prefix_bytes": prefix,
            "deterministic_builds": 2, "relocations": relocations,
        },
        "remaining_divergence": [
            "candidate is 15 bytes shorter than the complete target FDE",
            "target prebuilds the native-token error before its guard; candidate drops an explicit temporary after it",
            "target widens the kind byte before its zero test; candidate tests bpl first",
            "candidate uses GOT-plus-register slot calls instead of the target's direct RIP-relative memory calls",
        ],
        "negative_controls": {"corrupted_target_anchor_rejected": True,
                              "different_extent_rejected_for_registration": True},
        "gate_requested": False,
    }
    if "--write" in sys.argv:
        (HERE / "candidate.hex").write_text(code.hex() + "\n")
        (HERE / "candidate.disasm.txt").write_text(disasm)
        (HERE / "records.json").write_text(json.dumps(report, indent=2) + "\n")
    assert (HERE / "candidate.hex").read_text().strip() == code.hex(), "stale candidate.hex"
    assert (HERE / "candidate.disasm.txt").read_text() == disasm, "stale disassembly"
    assert json.loads((HERE / "records.json").read_text()) == report, "stale records.json"
    # A one-byte source-body mutation must not reproduce the recorded digest.
    mutated = bytearray(code)
    mutated[0] ^= 1
    assert digest(mutated) != report["candidate"]["source_body_sha256"]
    print(json.dumps({"target_bytes": len(target), "candidate_bytes": len(code),
                      "comparison_mode": "extent-mismatch", "deterministic_builds": 2,
                      "negative_controls": 2, "registered": False}, indent=2))


if __name__ == "__main__":
    main()
