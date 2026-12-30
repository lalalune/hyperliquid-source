#!/usr/bin/env python3
"""Statically rebuild and verify both node #115 decimal w2 schedule twins.

Neither the captured ELF nor the rebuilt ELF is executed. Registration is checked
separately by the focused unit test after the two complete comparisons are added.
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
TARGETS = [("w2a", 0x274B760, 0x277E390), ("w2b", 0x57C70C0, 0x57E1600)]
SIZE = 297
FIELDS = [0x17, 0x47, 0xB4]
SCALER_SLOT = 0x64E6468
SCALER_VA = 0x421E9D0


def _strict_object_pairs_211_2004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def read_va(data: bytes, secs: list[dict], va: int, size: int) -> bytes:
    hits = [s for s in secs if s["address"] and s["address"] <= va
            and va + size <= s["address"] + s["size"] and s["type"] != 8]
    require(len(hits) == 1, f"unmapped virtual address {va:#x}")
    s = hits[0]
    off = s["offset"] + va - s["address"]
    return data[off:off + size]


def table(data: bytes, secs: list[dict], name: str) -> bytes:
    s, = [s for s in secs if s["name"] == name]
    return data[s["offset"]:s["offset"] + s["size"]]


def rel32_dest(body: bytes, start: int, off: int) -> int:
    return start + off + 4 + struct.unpack_from("<i", body, off)[0]


def ignored_bytes(fields: list[int]) -> set[int]:
    return {i for off in fields for i in range(off, off + 4)}


def masked_equal(a: bytes, b: bytes, fields: list[int]) -> bool:
    require(len(a) == len(b), "masked comparison extent mismatch")
    ignored = ignored_bytes(fields)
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
    subprocess.run(CARGO, cwd=HERE / "probe", env=env, check=True,
                   text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    elf = target_dir / "release/l1_shared_decimal_w2_partial"
    return elf.read_bytes(), nm_symbols(elf)


def candidate(body_dir: Path) -> tuple[bytes, dict]:
    data, syms = build(body_dir)
    secs = sections(data)
    va, size, symbol = syms["wrapper"]
    require(size == SIZE, f"candidate size changed: {size}")
    fdes = {r["start"]: r for r in eh_frame_records(data, secs)[1]}
    require(va in fdes and fdes[va]["end"] == va + SIZE, "candidate FDE extent changed")
    body = read_va(data, secs, va, size)
    rel = relative_relocations(data, secs)
    fields = []
    drop_addresses = {v[0] for k, v in syms.items() if k.startswith("drop_")}
    require(drop_addresses, "missing automatic drop glue")
    resolved_drops = []
    for index, off in enumerate(FIELDS):
        if index == 0:
            require(body[off - 2:off] == b"\xff\x15", "candidate scaler GOT call changed")
            slot = rel32_dest(body, va, off)
            require(slot in rel, f"candidate slot {slot:#x} is not RELATIVE")
            require(rel[slot] == syms["scale_core"][0], "candidate scaler resolves incorrectly")
            kind = 41  # R_X86_64_GOTPCRELX
            role = "scale_core"
            target_va = slot
        else:
            require(body[off - 1] == 0xE8, f"candidate direct drop call {index} changed")
            dest = rel32_dest(body, va, off)
            require(dest in drop_addresses, f"candidate drop call {index} resolves incorrectly")
            resolved_drops.append(dest)
            kind = 4  # R_X86_64_PLT32
            role = "drop"
            target_va = dest
        fields.append({"offset": off, "width": 4, "kind": kind, "addend": -4,
                       "role": role, "target_va": hex(target_va)})
    require(len(set(resolved_drops)) == 1, "candidate drop calls do not share one glue body")
    require(syms["scale_core"][1] > 0, "missing scaler extent")
    return body, {"size": size, "symbol": symbol, "fde": fdes[va], "fields": fields,
                  "drop_glue_va": hex(resolved_drops[0])}


def measure(write: bool) -> dict:
    require("registry+https" not in (HERE / "probe/Cargo.lock").read_text(),
            "registry dependency appeared")
    target_path = ROOT / "artifacts/node/115/hl-node"
    target_data = target_path.read_bytes()
    require(digest(target_data) == SHA, "target SHA-256 mismatch")
    target_secs = sections(target_data)
    target_rel = relative_relocations(target_data, target_secs)
    require(target_rel.get(SCALER_SLOT) == SCALER_VA, "target scaler GOT addend changed")
    fdes = {r["start"]: r for r in eh_frame_records(target_data, target_secs)[1]}
    target_windows = []
    bodies = []
    for name, start, drop_va in TARGETS:
        require(start in fdes and fdes[start]["end"] == start + SIZE,
                f"target FDE changed at {start:#x}")
        body = read_va(target_data, target_secs, start, SIZE)
        fields = []
        for index, off in enumerate(FIELDS):
            expected = SCALER_SLOT if index == 0 else drop_va
            require(rel32_dest(body, start, off) == expected,
                    f"target relocation {name}+{off:#x} changed")
            opcode_ok = body[off - 2:off] == b"\xff\x15" if index == 0 else body[off - 1] == 0xE8
            require(opcode_ok, f"target call opcode changed at {name}+{off:#x}")
            fields.append({"offset": off, "width": 4,
                           "kind": 41 if index == 0 else 4, "addend": -4,
                           "target_va": hex(expected)})
        target_windows.append({"name": name, "start": hex(start), "end": hex(start + SIZE),
                               "size": SIZE, "fde": fdes[start], "body_sha256": digest(body),
                               "fields": fields})
        bodies.append(body)

    twin_controls = 0
    require(masked_equal(bodies[0], bodies[1], FIELDS), "target twins differ outside relocations")
    for off in range(SIZE):
        if off in ignored_bytes(FIELDS):
            continue
        bad = bytearray(bodies[1])
        bad[off] ^= 1
        require(not masked_equal(bodies[0], bytes(bad), FIELDS),
                f"missed target-twin mutation at {off:#x}")
        twin_controls += 1
    for off in FIELDS:
        if bodies[0][off:off + 4] != bodies[1][off:off + 4]:
            require(not masked_equal(bodies[0], bodies[1], [x for x in FIELDS if x != off]),
                    f"missing target-twin relocation mask at {off:#x}")
            twin_controls += 1

    with tempfile.TemporaryDirectory(prefix="w2-schedules-a-") as a, \
            tempfile.TemporaryDirectory(prefix="w2-schedules-b-") as b:
        first, candidate_record = candidate(Path(a))
        second, second_record = candidate(Path(b))
    require(first == second, "candidate bodies differ across two offline builds")
    require(candidate_record == second_record, "candidate metadata differs across two builds")

    candidate_controls = 0
    for window, target_body in zip(target_windows, bodies):
        normalized = masked_equal(first, target_body, FIELDS)
        require(normalized, f"candidate does not match {window['name']} outside relocations")
        raw_equal = sum(x == y for x, y in zip(first, target_body))
        nonrel_equal = sum(x == y for i, (x, y) in enumerate(zip(first, target_body))
                           if i not in ignored_bytes(FIELDS))
        require(nonrel_equal == SIZE - 3 * 4, f"non-relocation denominator changed for {window['name']}")
        window["comparison"] = {
            "extent_match": True,
            "relocation_qualified": True,
            "raw_equal_bytes": raw_equal,
            "raw_compared_bytes": SIZE,
            "non_relocation_equal_bytes": nonrel_equal,
            "non_relocation_compared_bytes": SIZE - 3 * 4,
            "masked_disp32_offsets": FIELDS,
        }
        for off in range(SIZE):
            if off in ignored_bytes(FIELDS):
                continue
            bad = bytearray(target_body)
            bad[off] ^= 1
            require(not masked_equal(first, bytes(bad), FIELDS),
                    f"missed {window['name']} candidate mutation at {off:#x}")
            candidate_controls += 1
        for off in FIELDS:
            if first[off:off + 4] != target_body[off:off + 4]:
                require(not masked_equal(first, target_body, [x for x in FIELDS if x != off]),
                        f"missing {window['name']} candidate mask at {off:#x}")
                candidate_controls += 1

    report = {
        "schema_version": 1,
        "work_item": HERE.name,
        "issue": 3914,
        "component": "l1-shared",
        "claim": "two complete selected-function schedule matches; concrete errors/drop glue unresolved",
        "target_sha256": SHA,
        "rustc": subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
        "cargo": " ".join(CARGO),
        "profile": {"opt_level": 3, "lto": False, "codegen_units": 16, "overflow_checks": True},
        "builds": 2,
        "target_scaler": {"got_slot": hex(SCALER_SLOT), "relative_addend": hex(SCALER_VA)},
        "target_windows": target_windows,
        "target_twin_non_relocation_equal_bytes": SIZE - 3 * 4,
        "candidate": {**candidate_record, "body_sha256": digest(first)},
        "negative_controls": {
            "target_twin_rejected": twin_controls,
            "candidate_twin_comparisons_rejected": candidate_controls,
            "total_rejected": twin_controls + candidate_controls,
        },
        "limitations": {
            "concrete_error_variants": "unresolved; Err112 is an ABI stand-in",
            "drop_glue_bodies": "unresolved; only call destinations are validated",
            "caller_ownership": "unresolved",
            "whole_component_gate": False,
        },
    }
    if write:
        (HERE / "body.bin").write_bytes(first)
        (HERE / "records.json").write_text(json.dumps(report, indent=2) + "\n")
    else:
        require((HERE / "body.bin").read_bytes() == first, "body.bin drift")
        require(json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_211_2004) == report, "records.json drift")
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report = measure(args.write)
    controls = report["negative_controls"]["total_rejected"]
    for window in report["target_windows"]:
        c = window["comparison"]
        print(f"PASS {window['name']}: 297/297 extent; "
              f"{c['non_relocation_equal_bytes']}/{c['non_relocation_compared_bytes']} non-relocation; "
              f"raw {c['raw_equal_bytes']}/{c['raw_compared_bytes']}; "
              f"relocation_qualified={c['relocation_qualified']}")
    print(f"PASS: two deterministic offline builds; {controls} controls rejected")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
