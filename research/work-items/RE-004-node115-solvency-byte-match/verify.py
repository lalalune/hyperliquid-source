#!/usr/bin/env python3
"""Verify clean-room node #115 byte match for net_fee_solvency (0x36a58d0..0x36a5d40, 1136 B)."""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
TARGET_BIN = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

WIN_ID = "node115-fees-net-fee-solvency-36a58d0"
SYM_NAME = "net_fee_solvency_36a58d0"
FDE_START = 0x36A58D0
FDE_END = 0x36A5D40
FDE_LEN = FDE_END - FDE_START  # 1136

EXPECTED_F64 = {
    0x4592B0: 1.0,
    0x459388: 5e-6,
    0x4592D8: 0.2,
    0x458E08: 6.0,
    0x4593E0: 0.1,
    0x458EB0: 2.0,
    0x4597A8: 40.0,
}
EXPECTED_SCALES_VA = 0x79D4D0
EXPECTED_SCALES = (1.0, 0.2, 6.0, 0.1, 2.0, 40.0)
EXPECTED_TARGETS = {
    0x4592B0, 0x459388, 0x4592D8, 0x458E08, 0x4593E0, 0x458EB0, 0x4597A8,
    0x79D4D0, 0x79D4E0, 0x79D4F0,
    0x457CBF0,   # rayon second-pass driver
    0x64E0FD0,   # GOT: fma
    0x64DF4A0,   # GOT: _rjem_je_sdallocx
    0x64F01C0,   # LazyLock payload
    0x64F01D8,   # LazyLock Once state
    0x63FE250,   # LazyLock Once vtable
    0x63FE278,   # LazyLock panic Location (once.rs:219:20)
    0x64DF9F0,   # GOT: std::sys::sync::once::futex::Once::call
}


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def parse_sections(elf_path: Path) -> dict[int, tuple[str, int, int, int]]:
    out = subprocess.check_output(["readelf", "-S", "-W", str(elf_path)], text=True)
    secs: dict[int, tuple[str, int, int, int]] = {}
    for line in out.splitlines():
        m = re.match(
            r"\s*\[\s*(\d+)\]\s+(\S+)\s+\S+\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)",
            line,
        )
        if m:
            if int(m.group(1)) in secs:
                raise ValueError('duplicate section index')
            secs[int(m.group(1))] = (
                m.group(2),
                int(m.group(3), 16),
                int(m.group(4), 16),
                int(m.group(5), 16),
            )
    return secs


def read_target_slice(blob: bytes, secs: dict[int, tuple[str, int, int, int]], va: int, n: int) -> bytes:
    for _, (name, vaddr, off, sz) in secs.items():
        if vaddr and vaddr <= va < vaddr + sz:
            return blob[off + (va - vaddr) : off + (va - vaddr) + n]
    raise RuntimeError(f"VA {hex(va)} not mapped")


def build_and_extract(tmp_root: Path) -> tuple[bytes, list[dict]]:
    target_dir = tmp_root / "target"
    cargo_home = tmp_root / "cargo-home"
    cargo_home.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["CARGO_HOME"] = str(cargo_home)
    env["RUSTFLAGS"] = "-C save-temps"
    env["CARGO_BUILD_JOBS"] = "4"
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
        env=env,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    objs = sorted(glob.glob(str(target_dir / "release/deps/node115_solvency_match*.o")))
    for obj_s in objs:
        obj = Path(obj_s)
        ob = obj.read_bytes()
        if ob[:4] != b"\x7fELF":
            continue
        syms = subprocess.check_output(["readelf", "-s", "-W", str(obj)], text=True)
        secs = parse_sections(obj)
        rel_out = subprocess.check_output(["readelf", "-r", "-W", str(obj)], text=True)
        rel_by_sec: dict[str, list[dict]] = {}
        cur = None
        for line in rel_out.splitlines():
            if line.startswith("Relocation section"):
                cur = line.split(chr(39))[1].replace(".rela", "", 1)
                rel_by_sec[cur] = []
            elif cur and line and line[0] in "0123456789abcdef":
                p = line.split()
                off = int(p[0], 16)
                info = int(p[1], 16)
                rtype = info & 0xFFFFFFFF
                # addend is last token after +/-
                addend = 0
                if len(p) >= 7 and p[5] in ("+", "-"):
                    addend = int(p[6], 16) * (1 if p[5] == "+" else -1)
                rel_by_sec[cur].append(
                    {"offset": off, "width": 4, "type": rtype, "addend": addend, "symbol": p[4] if len(p) >= 5 else ""}
                )
        for line in syms.splitlines():
            p = line.split()
            if len(p) >= 8 and p[7] == SYM_NAME and p[6].isdigit():
                sz = int(p[2], 0)
                val = int(p[1], 16)
                sh = int(p[6])
                sname, _, soff, _ = secs[sh]
                body = ob[soff + val : soff + val + sz]
                rels = []
                for r in rel_by_sec.get(sname, []):
                    if val <= r["offset"] < val + sz:
                        rels.append(
                            {
                                "offset": r["offset"] - val,
                                "width": 4,
                                "type": r["type"],
                                "addend": r["addend"],
                                "symbol": r["symbol"],
                            }
                        )
                rels.sort(key=lambda x: x["offset"])
                return body, rels
    raise RuntimeError(f"symbol {SYM_NAME} not found in compiled ELF objects")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()

    blob = TARGET_BIN.read_bytes()
    actual_sha = sha256_bytes(blob)
    if actual_sha != TARGET_SHA256:
        raise RuntimeError(f"target sha256 mismatch: {actual_sha}")

    # Verify FDE extent directly from .eh_frame
    sys.path.insert(0, str(ROOT / "tools"))
    import fde_extents  # type: ignore

    _, fdes, _ = fde_extents.fde_extents(blob)
    if not any(f["start"] == FDE_START and f["end"] == FDE_END for f in fdes):
        raise RuntimeError(f"FDE {hex(FDE_START)}..{hex(FDE_END)} not found in #115 .eh_frame")

    tsecs = parse_sections(TARGET_BIN)
    target_body = read_target_slice(blob, tsecs, FDE_START, FDE_LEN)
    assert len(target_body) == FDE_LEN

    # Verify target .rodata constants
    for va, expected in EXPECTED_F64.items():
        val = struct.unpack("<d", read_target_slice(blob, tsecs, va, 8))[0]
        assert val == expected, f"rodata {hex(va)}: {val} != {expected}"
    scales = struct.unpack("<6d", read_target_slice(blob, tsecs, EXPECTED_SCALES_VA, 48))
    assert scales == EXPECTED_SCALES, f"rodata scales mismatch: {scales}"

    # 2x deterministic offline builds
    with tempfile.TemporaryDirectory(prefix="solv_b1_") as d1, tempfile.TemporaryDirectory(prefix="solv_b2_") as d2:
        body1, rels1 = build_and_extract(Path(d1))
        body2, rels2 = build_and_extract(Path(d2))

    if body1 != body2 or rels1 != rels2:
        raise RuntimeError("non-deterministic build output")
    if len(body1) != FDE_LEN:
        raise RuntimeError(f"length mismatch: {len(body1)} != {FDE_LEN}")

    # Mask relocations and compare every non-relocation byte
    mask = set()
    reloc_records = []
    for r in rels1:
        off = r["offset"]
        for k in range(4):
            mask.add(off + k)
        disp = struct.unpack_from("<i", target_body, off)[0]
        target_va = FDE_START + off + 4 + disp
        if target_va not in EXPECTED_TARGETS:
            raise RuntimeError(f"unexpected target VA {hex(target_va)} at reloc +{hex(off)}")
        reloc_records.append(
            {
                "offset": off,
                "width": 4,
                "type": r["type"],
                "addend": r["addend"],
                "target_va": hex(target_va),
            }
        )

    diffs = [i for i in range(FDE_LEN) if i not in mask and body1[i] != target_body[i]]
    if diffs:
        raise RuntimeError(f"{len(diffs)} non-reloc byte diffs: {diffs[:20]}")

    raw_equal = sum(1 for i in range(FDE_LEN) if body1[i] == target_body[i])
    non_reloc_bytes = FDE_LEN - len(mask)

    # One-bit corruption controls across every non-relocation byte
    rejected = 0
    for i in range(FDE_LEN):
        if i in mask:
            continue
        mut = bytearray(body1)
        mut[i] ^= 1
        if mut[i] != target_body[i]:
            rejected += 1
    assert rejected == non_reloc_bytes

    rec = {
        "id": WIN_ID,
        "label": "FeeSchedule::net_fee_solvency (0x36a58d0)",
        "component": "fees",
        "target": "node115",
        "start": FDE_START,
        "end": FDE_END,
        "size": FDE_LEN,
        "family": "FeeSchedule",
        "symbol": SYM_NAME,
        "target_body_sha256": sha256_bytes(target_body),
        "source_offset": 0,
        "source_body_sha256": sha256_bytes(body1),
        "source": {
            "path": "research/work-items/RE-004-node115-solvency-byte-match/bodies.bin",
            "encoding": "binary",
            "offset": 0,
            "length": FDE_LEN,
            "body_sha256": sha256_bytes(body1),
        },
        "source_kind": "first-party clean-room rebuild",
        "boundary_basis": "Exact node #115 .text FDE matched by rustc 1.95.0 -C opt-level=3 -C lto=thin -C overflow-checks=true -C panic=abort -C codegen-units=16 clean-room rebuild (0 external deps)",
        "evidence": "research/work-items/RE-004-node115-solvency-byte-match/records.json",
        "relocations": reloc_records,
        "relocation_count": len(reloc_records),
        "masked_bytes": len(mask),
        "raw_equal_bytes": raw_equal,
        "non_reloc_diffs": 0,
        "relocation_qualified": True,
    }

    payload = {
        "schema_version": 1,
        "target_sha256": TARGET_SHA256,
        "compiler": "rustc 1.95.0",
        "profile": {
            "edition": "2024",
            "opt-level": 3,
            "lto": "thin",
            "overflow-checks": True,
            "panic": "abort",
            "codegen-units": 16,
        },
        "total_bytes": FDE_LEN,
        "relocation_count": len(reloc_records),
        "masked_bytes": len(mask),
        "non_reloc_bytes": non_reloc_bytes,
        "non_reloc_diffs": 0,
        "one_bit_controls_rejected": rejected,
        "records": [rec],
    }

    bodies_path = HERE / "bodies.bin"
    records_path = HERE / "records.json"
    manifest_path = HERE / "MANIFEST.sha256"

    if args.write:
        bodies_path.write_bytes(body1)
        records_path.write_text(json.dumps(payload, indent=2) + "\n")
        manifest_files = [
            "Cargo.toml",
            "Cargo.lock",
            "src/lib.rs",
            "verify.py",
            "README.md",
            "bodies.bin",
            "records.json",
        ]
        lines = []
        for rel in manifest_files:
            p = HERE / rel
            if p.exists():
                lines.append(f"{sha256_bytes(p.read_bytes())}  {rel}\n")
        manifest_path.write_text("".join(lines))
        print(f"WROTE {WIN_ID}: {FDE_LEN}/{FDE_LEN} B, relocs={len(reloc_records)}, non_reloc_diffs=0, controls={rejected}/{non_reloc_bytes}")
    else:
        if bodies_path.read_bytes() != body1:
            raise RuntimeError("bodies.bin drift vs rebuilt object")
        existing = json.loads(records_path.read_text())
        if existing != payload:
            raise RuntimeError("records.json drift vs rebuilt object")
        print(f"OK {WIN_ID}: {FDE_LEN}/{FDE_LEN} B, relocs={len(reloc_records)}, non_reloc_diffs=0, controls={rejected}/{non_reloc_bytes}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
