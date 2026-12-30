#!/usr/bin/env python3
"""Verify Node #115 EVM TxType compact JSON serializer (0x5b5de10..0x5b5dfde, 462 B).

Usage:
  python3 verify.py                # verify committed bodies.bin & records.json against hl-node #115
  python3 verify.py --write        # rebuild twice deterministically, write bodies.bin & records.json
  python3 verify.py --rebuild      # rebuild twice deterministically and assert exact match to committed packet
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

NODE115_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_ID = "node115-i3918-evm-tx-type-ser-5b5de10"
TARGET_START = 0x5B5DE10
TARGET_END = 0x5B5DFDE
TARGET_LEN = TARGET_END - TARGET_START
EXPECTED_STRINGS = [
    (54, 0x93E384, b"Legacy"),
    (102, 0x93E3A2, b"Eip7702"),
    (142, 0x93E394, b"Eip1559"),
    (182, 0x93E39B, b"Eip4844"),
    (222, 0x93E38D, b"Eip2930"),
]
EXPECTED_CALLEES = {
    235: (0x50A3510, "serde_json::ser::format_escaped_str_contents"),
    287: (0x5963A10, "alloc::raw_vec::RawVecInner::reserve::do_reserve_and_handle"),
    317: (0x5963A10, "alloc::raw_vec::RawVecInner::reserve::do_reserve_and_handle"),
    350: (0x5963A10, "alloc::raw_vec::RawVecInner::reserve::do_reserve_and_handle"),
    383: (0x5963A10, "alloc::raw_vec::RawVecInner::reserve::do_reserve_and_handle"),
    416: (0x5963A10, "alloc::raw_vec::RawVecInner::reserve::do_reserve_and_handle"),
    449: (0x5963A10, "alloc::raw_vec::RawVecInner::reserve::do_reserve_and_handle"),
}
EXPECTED_JUMPTABLE_VA = 0x93E1C0
EXPECTED_JUMPTABLE_TARGETS = [0x5B5DE24, 0x5B5DECC, 0x5B5DE7C, 0x5B5DEA4, 0x5B5DE54]


def _strict_object_pairs_214_2134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def _sha256(data: bytes) -> str:
    return sha256(data).hexdigest()


def _load_elf(data: bytes):
    helper = runpy.run_path(
        str(ROOT / "research/work-items/RE-002-i3929-serde-content-visitor-census/census.py")
    )
    text, locations, _, frames = helper["load_node115_elf"](data)
    shift = text["offset"] - text["address"]
    return helper, text, locations, frames, shift


def _vaddr_to_off(data: bytes, va: int) -> int:
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    for i in range(e_phnum):
        p_type, _p_flags, p_off, p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = (
            struct.unpack_from("<IIQQQQQQ", data, e_phoff + i * e_phentsize)
        )
        if p_type == 1 and p_vaddr <= va < p_vaddr + p_filesz:
            return p_off + (va - p_vaddr)
    raise ValueError(f"VA 0x{va:x} not mapped in PT_LOAD")


def build_once(target_dir: Path, helper) -> tuple[str, bytes, list[dict], tuple[str, bytes, list[dict]]]:
    if target_dir.exists():
        shutil.rmtree(target_dir)
    env = os.environ.copy()
    env["RUSTFLAGS"] = f"-C save-temps --remap-path-prefix={ROOT}=/src"
    env["CARGO_PROFILE_RELEASE_CODEGEN_UNITS"] = "64"
    env["CARGO_TARGET_DIR"] = str(target_dir)
    subprocess.run(
        [
            "cargo",
            "+1.95.0",
            "build",
            "--release",
            "--offline",
            "--locked",
            "--manifest-path",
            str(HERE / "Cargo.toml"),
        ],
        check=True,
        env=env,
    )
    matched = None
    control = None
    for of in sorted((target_dir / "release/deps").glob("alloy_codecs-*.rcgu.o")):
        for names, body, rels in helper["object_functions_xindex"](of.read_bytes()):
            sym = names[0]
            rel_dicts = [
                {"offset": r[0], "type": r[1], "kind": r[1], "width": 4, "addend": r[2]}
                for r in rels
            ]
            if "EvmTxTypeControlRenamed" in sym and len(body) > 200:
                control = (sym, body, rel_dicts)
            elif "EvmTxType" in sym and "Control" not in sym and len(body) == TARGET_LEN:
                matched = (sym, body, rel_dicts)
    if matched is None:
        raise RuntimeError("Failed to find 462-byte EvmTxType::serialize object function")
    if control is None:
        raise RuntimeError("Failed to find EvmTxTypeControlRenamed negative control function")
    return matched[0], matched[1], matched[2], control


def check_target_grounding(data: bytes, target_bytes: bytes, body: bytes, rels: list[dict]) -> dict:
    cmp_res = byte_progress.compare(body, target_bytes, rels)
    if not cmp_res["relocation_qualified"]:
        raise AssertionError(f"Non-relocation diffs: {cmp_res['non_relocation_difference_offsets']}")
    if cmp_res["non_relocation_difference_offsets"]:
        raise AssertionError(f"Unexpected diffs: {cmp_res['non_relocation_difference_offsets']}")

    # Verify jump table entries and rodata strings & callee addresses in hl-node #115
    rel_map = {r["offset"]: r for r in rels}
    jt_rel = rel_map[7]
    jt_disp = struct.unpack_from("<i", target_bytes, 7)[0]
    jt_va = TARGET_START + 7 - jt_rel["addend"] + jt_disp
    if jt_va != EXPECTED_JUMPTABLE_VA:
        raise AssertionError(f"Jump table VA mismatch: 0x{jt_va:x}")
    jt_off = _vaddr_to_off(data, jt_va)
    jt_targets = [jt_va + struct.unpack_from("<i", data, jt_off + 4 * i)[0] for i in range(5)]
    if jt_targets != EXPECTED_JUMPTABLE_TARGETS:
        raise AssertionError(f"Jump table targets mismatch: {[hex(x) for x in jt_targets]}")

    for off, exp_va, exp_bytes in EXPECTED_STRINGS:
        r = rel_map[off]
        disp = struct.unpack_from("<i", target_bytes, off)[0]
        va = TARGET_START + off - r["addend"] + disp
        if va != exp_va:
            raise AssertionError(f"String VA mismatch at +{off}: 0x{va:x} != 0x{exp_va:x}")
        foff = _vaddr_to_off(data, va)
        actual = data[foff : foff + len(exp_bytes)]
        if actual != exp_bytes:
            raise AssertionError(f"Rodata mismatch at 0x{va:x}: {actual!r} != {exp_bytes!r}")

    for off, (exp_va, _role) in EXPECTED_CALLEES.items():
        r = rel_map[off]
        disp = struct.unpack_from("<i", target_bytes, off)[0]
        va = TARGET_START + off - r["addend"] + disp
        if va != exp_va:
            raise AssertionError(f"Callee VA mismatch at +{off}: 0x{va:x} != 0x{exp_va:x}")

    # Negative mutation controls: flipping any non-relocation byte must fail relocation_qualified
    masked = {r["offset"] + i for r in rels for i in range(4)}
    probe_offsets = [0, 3, 16, 40, 230, 461]
    for po in probe_offsets:
        if po in masked:
            continue
        mut = bytearray(body)
        mut[po] ^= 0x01
        if byte_progress.compare(bytes(mut), target_bytes, rels)["relocation_qualified"]:
            raise AssertionError(f"Mutation control at offset {po} was not rejected")

    return cmp_res


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args()

    node_path = ROOT / "artifacts/node/115/hl-node"
    data = node_path.read_bytes()
    if _sha256(data) != NODE115_SHA256:
        raise AssertionError("Node #115 SHA-256 mismatch")

    helper, text, _locations, frames, shift = _load_elf(data)
    if frames.get(TARGET_START) != TARGET_END:
        raise AssertionError(f"FDE extent mismatch for 0x{TARGET_START:x}: {frames.get(TARGET_START)}")
    target_bytes = data[TARGET_START + shift : TARGET_END + shift]
    if len(target_bytes) != TARGET_LEN:
        raise AssertionError("Target slice length mismatch")

    if args.write or args.rebuild:
        work_root = ROOT / "work/evm-tx-type-ser-5b5de10"
        sym1, body1, rels1, ctl1 = build_once(work_root / "build1", helper)
        sym2, body2, rels2, ctl2 = build_once(work_root / "build2", helper)
        if body1 != body2 or rels1 != rels2:
            raise AssertionError("Non-deterministic double build")
        cmp_res = check_target_grounding(data, target_bytes, body1, rels1)

        # Verify source negative control fails length or comparison
        ctl_sym, ctl_body, ctl_rels = ctl1
        ctl_rejected = len(ctl_body) != TARGET_LEN or not byte_progress.compare(
            ctl_body, target_bytes, ctl_rels
        )["relocation_qualified"]
        if not ctl_rejected:
            raise AssertionError(f"Source negative control {ctl_sym} unexpectedly matched")

        # Also run Rust unit tests offline
        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = str(work_root / "tests")
        subprocess.run(
            [
                "cargo",
                "+1.95.0",
                "test",
                "--offline",
                "--locked",
                "--lib",
                "--manifest-path",
                str(HERE / "Cargo.toml"),
            ],
            check=True,
            env=env,
        )

        record = {
            "id": WINDOW_ID,
            "component": "evm",
            "dependency": None,
            "target": "node115",
            "start": TARGET_START,
            "end": TARGET_END,
            "length": TARGET_LEN,
            "offset": 0,
            "symbol": sym1,
            "body_sha256": _sha256(body1),
            "target_body_sha256": _sha256(target_bytes),
            "raw_equal_bytes": cmp_res["raw_equal_bytes"],
            "non_relocation_bytes": cmp_res["non_relocation_bytes"],
            "equal_non_relocation_bytes": cmp_res["equal_non_relocation_bytes"],
            "relocation_qualified": True,
            "relocations": rels1,
            "jump_table_va": hex(EXPECTED_JUMPTABLE_VA),
            "jump_table_targets": [hex(x) for x in EXPECTED_JUMPTABLE_TARGETS],
            "rodata_strings": [
                {"offset": o, "va": hex(va), "text": s.decode()} for o, va, s in EXPECTED_STRINGS
            ],
            "callees": [
                {"offset": o, "va": hex(va), "role": role}
                for o, (va, role) in sorted(EXPECTED_CALLEES.items())
            ],
        }
        doc = {
            "target_sha256": NODE115_SHA256,
            "packet": HERE.relative_to(ROOT).as_posix(),
            "bodies_sha256": _sha256(body1),
            "double_build_equal": True,
            "source_negative_control": {
                "symbol": ctl_sym,
                "length": len(ctl_body),
                "rejected": True,
            },
            "windows_total": 1,
            "bytes_total": TARGET_LEN,
            "raw_equal_bytes": cmp_res["raw_equal_bytes"],
            "windows": [record],
        }
        if args.write:
            (HERE / "bodies.bin").write_bytes(body1)
            (HERE / "records.json").write_text(json.dumps(doc, indent=2) + "\n")
            print(f"WROTE {WINDOW_ID}: {TARGET_LEN} B, raw={cmp_res['raw_equal_bytes']}/{TARGET_LEN}, 0 diffs")
            return 0
        # --rebuild check against committed files
        if (HERE / "bodies.bin").read_bytes() != body1:
            raise AssertionError("Rebuilt bodies.bin does not match committed bodies.bin")

    # Static verification of committed bodies.bin & records.json
    bodies = (HERE / "bodies.bin").read_bytes()
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_214_2134)
    if doc["target_sha256"] != NODE115_SHA256:
        raise AssertionError("records.json target_sha256 mismatch")
    if doc["bodies_sha256"] != _sha256(bodies):
        raise AssertionError("bodies.bin sha256 mismatch")
    w = doc["windows"][0]
    body = bodies[w["offset"] : w["offset"] + w["length"]]
    if _sha256(body) != w["body_sha256"]:
        raise AssertionError("window body_sha256 mismatch")
    if _sha256(target_bytes) != w["target_body_sha256"]:
        raise AssertionError("target_body_sha256 mismatch")
    cmp_res = check_target_grounding(data, target_bytes, body, w["relocations"])
    if cmp_res["raw_equal_bytes"] != w["raw_equal_bytes"]:
        raise AssertionError("raw_equal_bytes mismatch")
    print(
        f"OK {WINDOW_ID}: 0x{TARGET_START:x}..0x{TARGET_END:x} ({TARGET_LEN} B, "
        f"raw={cmp_res['raw_equal_bytes']}/{TARGET_LEN}, relocs={len(w['relocations'])}, 0 non-reloc diffs)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
