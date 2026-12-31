#!/usr/bin/env python3
"""Statically rebuild and measure the unregistered node #115 w2 partial candidate.

Neither the captured ELF nor the rebuilt ELF is executed. This verifier requires
an extent mismatch: it must never be converted into a coverage claim without a
new, independently reviewed exact comparison.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import digest, require  # noqa: E402
require = (lambda ok, message, _r=require: _r(bool(ok), message))  # noqa: E731; byte_progress.require takes an exact bool since bad2042874
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CARGO = ["cargo", "+1.95.0", "build", "--offline", "--locked", "--release"]
TARGETS = [("w2a", 0x274B760), ("w2b", 0x57C70C0)]
SIZE = 297
CANDIDATE_SIZE = 293
# disp32 positions, not instruction starts.
TARGET_FIELDS = [0x17, 0x47, 0xB4]
CANDIDATE_FIELDS = [0x19, 0x40, 0xAA]


def _strict_object_pairs_225_0304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def read_va(data: bytes, secs: list[dict], va: int, size: int) -> bytes:
    hits = [s for s in secs if s["address"] and s["address"] <= va
            and va + size <= s["address"] + s["size"] and s["type"] != 8]
    require(hits, f"unmapped virtual address {va:#x}")
    s = hits[0]
    off = s["offset"] + va - s["address"]
    return data[off:off + size]


def table(data: bytes, secs: list[dict], name: str) -> bytes:
    s, = [s for s in secs if s["name"] == name]
    return data[s["offset"]:s["offset"] + s["size"]]


def rel32_dest(body: bytes, start: int, off: int) -> int:
    return start + off + 4 + struct.unpack_from("<i", body, off)[0]


def masked_equal(a: bytes, b: bytes, fields: list[int]) -> bool:
    require(len(a) == len(b), "masked comparison extent mismatch")
    ignored = {i for off in fields for i in range(off, off + 4)}
    return all(i in ignored or x == y for i, (x, y) in enumerate(zip(a, b)))


def nm_symbols(elf: Path) -> dict[str, tuple[int, int, str]]:
    out = {}
    for line in subprocess.check_output(["nm", "-S", str(elf)], text=True).splitlines():
        parts = line.split()
        if len(parts) != 4:
            continue
        address, size, _kind, name = parts
        if "decimal_scaler_w2" in name:
            key = "wrapper"
        elif "l1_shared_decimal_w2_dep10scale_core" in name:
            key = "scale_core"
        elif "l1_shared_decimal_w2_dep..Err112" in name and "drop_in_place" in name:
            key = f"drop_{address}"
        else:
            continue
        require(key not in out, f"duplicate {key} symbol")
        out[key] = (int(address, 16), int(size, 16), name)
    return out


def relative_relocations(data: bytes, secs: list[dict]) -> dict[int, int]:
    return {va: addend for va, info, addend in struct.iter_unpack(
        "<QQq", table(data, secs, ".rela.dyn")) if info & 0xFFFFFFFF == 8}


def build(target_dir: Path) -> tuple[bytes, dict[str, tuple[int, int, str]]]:
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    proc = subprocess.run(CARGO, cwd=HERE / "probe", env=env, check=True,
                          text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    elf = target_dir / "release/l1_shared_decimal_w2_partial"
    return elf.read_bytes(), nm_symbols(elf)


def candidate(body_dir: Path) -> tuple[bytes, dict]:
    data, syms = build(body_dir)
    secs = sections(data)
    va, size, symbol = syms["wrapper"]
    require(size == CANDIDATE_SIZE, f"candidate size changed: {size}")
    body = read_va(data, secs, va, size)
    rel = relative_relocations(data, secs)
    fields = []
    drop_addresses = {v[0] for k, v in syms.items() if k.startswith("drop_")}
    require(drop_addresses, "missing automatic drop glue")
    for index, off in enumerate(CANDIDATE_FIELDS):
        role = "scale_core" if index == 0 else "drop"
        if index == 0:
            require(body[off - 2:off] == b"\xff\x15", "candidate scaler GOT call changed")
            slot = rel32_dest(body, va, off)
            require(slot in rel, f"candidate slot {slot:#x} is not RELATIVE")
            require(rel[slot] == syms[role][0], "candidate scaler call resolves incorrectly")
            kind = "GOTPCREL"
        else:
            require(body[off - 1] == 0xE8, f"candidate direct drop call {index} changed")
            require(rel32_dest(body, va, off) in drop_addresses,
                    f"candidate drop call {index} resolves incorrectly")
            kind = "PLT32"
        fields.append({"offset": off, "width": 4, "kind": kind, "role": role})
    require(syms["scale_core"][1] > 0, "missing scaler extent")
    return body, {"size": size, "symbol": symbol, "fields": fields}


def measure(write: bool) -> dict:
    target_path = ROOT / "artifacts/node/115/hl-node"
    target_data = target_path.read_bytes()
    require(digest(target_data) == SHA, "target SHA-256 mismatch")
    target_secs = sections(target_data)
    fdes = {r["start"]: r for r in eh_frame_records(target_data, target_secs)[1]}
    target_windows = []
    bodies = []
    for name, start in TARGETS:
        require(start in fdes and fdes[start]["end"] == start + SIZE,
                f"target FDE changed at {start:#x}")
        body = read_va(target_data, target_secs, start, SIZE)
        fields = []
        for index, off in enumerate(TARGET_FIELDS):
            expected = 0x64E6468 if index == 0 else (0x277E390 if name == "w2a" else 0x57E1600)
            require(rel32_dest(body, start, off) == expected,
                    f"target relocation {name}+{off:#x} changed")
            opcode_ok = body[off - 2:off] == b"\xff\x15" if index == 0 else body[off - 1] == 0xE8
            require(opcode_ok, f"target call opcode changed at {name}+{off:#x}")
            fields.append({"offset": off, "width": 4,
                           "kind": "GOTPCREL" if index == 0 else "PLT32",
                           "target_va": hex(expected)})
        target_windows.append({"name": name, "start": hex(start), "end": hex(start + SIZE),
                               "size": SIZE, "fde": fdes[start], "body_sha256": digest(body),
                               "fields": fields})
        bodies.append(body)

    # Positive invariant and exhaustive one-byte corruption controls outside relocations.
    require(masked_equal(bodies[0], bodies[1], TARGET_FIELDS), "target twins differ outside relocations")
    rejected = 0
    for off in range(SIZE):
        if any(f <= off < f + 4 for f in TARGET_FIELDS):
            continue
        bad = bytearray(bodies[1])
        bad[off] ^= 1
        require(not masked_equal(bodies[0], bytes(bad), TARGET_FIELDS),
                f"missed target-twin mutation at {off:#x}")
        rejected += 1
    for off in TARGET_FIELDS:
        if bodies[0][off:off + 4] != bodies[1][off:off + 4]:
            require(not masked_equal(bodies[0], bodies[1], [x for x in TARGET_FIELDS if x != off]),
                    f"missing relocation mask at {off:#x}")
            rejected += 1

    with tempfile.TemporaryDirectory(prefix="w2-partial-a-") as a, tempfile.TemporaryDirectory(prefix="w2-partial-b-") as b:
        first, candidate_record = candidate(Path(a))
        second, _ = candidate(Path(b))
    require(first == second, "candidate bodies differ across two offline builds")
    if not write:
        # The call fields hold distances inside the probe's own ELF, which move with the build folder; candidate() checked
        # where they lead. Every other byte must be the recorded one.
        kept = (HERE / "body.bin").read_bytes()
        require(masked_equal(first, kept, CANDIDATE_FIELDS), "body.bin drift")
        first = kept
    require(len(first) != SIZE, "partial candidate unexpectedly reached target extent; re-review required")
    same = sum(x == y for x, y in zip(first, bodies[0]))
    report = {
        "schema_version": 1,
        "work_item": HERE.name,
        "issue": 3914,
        "component": "l1-shared",
        "claim": "partial only; no byte-window registration",
        "target_sha256": SHA,
        "rustc": subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
        "cargo": " ".join(CARGO),
        "profile": {"opt_level": 2, "lto": False, "codegen_units": 16, "overflow_checks": True},
        "builds": 2,
        "target_windows": target_windows,
        "target_twin_non_relocation_equal_bytes": SIZE - 3 * 4,
        "candidate": {**candidate_record, "body_sha256": digest(first)},
        "comparison": {
            "extent_match": False,
            "relocation_qualified": False,
            "same_offset_equal_bytes_over_candidate": same,
            "same_offset_different_bytes_over_candidate": CANDIDATE_SIZE - same,
            "note": "Same-offset bytes are diagnostic only; no alignment or equivalence claim.",
        },
        "negative_controls_rejected": rejected,
    }
    blob = first
    if write:
        (HERE / "body.bin").write_bytes(blob)
        (HERE / "records.json").write_text(json.dumps(report, indent=2) + "\n")
    else:
        require(json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_225_0304) == report, "records.json drift")
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report = measure(args.write)
    c = report["comparison"]
    candidate_size = report["candidate"]["size"]
    extent_match = c["extent_match"]
    relocation_qualified = c["relocation_qualified"]
    negative_controls_rejected = report["negative_controls_rejected"]
    print(f"PASS PARTIAL: 2 target FDEs, 297 B each; candidate {candidate_size} B; "
          f"extent_match={extent_match}; relocation_qualified={relocation_qualified}; "
          f"twins 285/285 non-relocation bytes equal; {negative_controls_rejected} controls rejected; unregistered")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
