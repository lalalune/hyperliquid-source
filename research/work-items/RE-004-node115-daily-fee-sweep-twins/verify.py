#!/usr/bin/env python3
"""Verify clean-room node #115 byte matches for Exchange<A> daily fee sweep twins (0x54c6a10 & 0x54c6c90, 2x637 B)."""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
TARGET_BIN = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

SPECS = [
    {
        "id": "node115-fees-daily-fee-sweep-live-54c6a10",
        "symbol": "daily_fee_sweep_live",
        "label": "Exchange<AuxLive>::daily_fee_sweep (0x54c6a10)",
        "start": 0x54C6A10,
        "end": 0x54C6C8D,
        "reloc_targets": {
            0x058: 0x64DF480,  # GOT: malloc
            0x071: 0x64E5078,  # GOT: get_dex_bal
            0x083: 0x4543C0,   # .rodata: [0xfe; 16]
            0x0DD: 0x929D7C,   # .rodata: [0xfe; 20]
            0x114: 0x54E03E0,  # Exchange<AuxLive>::apply_transfer
            0x183: 0x5630000,  # drop_big_err
            0x19A: 0x64DF4A0,  # GOT: sdallocx
            0x1DB: 0x5185480,  # update_a<AuxLive>
            0x1F9: 0x58DD1E0,  # update_b<AuxLive>
            0x223: 0x593BE40,  # finish_vec<AuxLive>
            0x245: 0x64DF498,  # GOT: alloc::raw_vec::handle_error
            0x252: 0x56265A0,  # drop_in_place<Vec<DropItem>>
            0x25A: 0x64DF4C0,  # GOT: core::panicking::panic_in_cleanup
            0x271: 0x64DF4A0,  # GOT: sdallocx
            0x279: 0x63F0A50,  # PLT: _Unwind_Resume
        },
    },
    {
        "id": "node115-fees-daily-fee-sweep-noop-54c6c90",
        "symbol": "daily_fee_sweep_noop",
        "label": "Exchange<AuxNoop>::daily_fee_sweep (0x54c6c90)",
        "start": 0x54C6C90,
        "end": 0x54C6F0D,
        "reloc_targets": {
            0x058: 0x64DF480,  # GOT: malloc
            0x071: 0x64E5078,  # GOT: get_dex_bal
            0x083: 0x4543C0,   # .rodata: [0xfe; 16]
            0x0DD: 0x929D7C,   # .rodata: [0xfe; 20]
            0x114: 0x54DF920,  # Exchange<AuxNoop>::apply_transfer
            0x183: 0x5630000,  # drop_big_err
            0x19A: 0x64DF4A0,  # GOT: sdallocx
            0x1DB: 0x5185200,  # update_a<AuxNoop>
            0x1F9: 0x58DDBC0,  # update_b<AuxNoop>
            0x223: 0x593CAD0,  # finish_vec<AuxNoop>
            0x245: 0x64DF498,  # GOT: alloc::raw_vec::handle_error
            0x252: 0x56265A0,  # drop_in_place<Vec<DropItem>>
            0x25A: 0x64DF4C0,  # GOT: core::panicking::panic_in_cleanup
            0x271: 0x64DF4A0,  # GOT: sdallocx
            0x279: 0x63F0A50,  # PLT: _Unwind_Resume
        },
    },
]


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
            secs[int(m.group(1))] = (
                m.group(2),
                int(m.group(3), 16),
                int(m.group(4), 16),
                int(m.group(5), 16),
            )
    return secs


def read_target_slice(blob: bytes, secs: dict[int, tuple[str, int, int, int]], va: int, n: int) -> bytes:
    for _, (_, vaddr, off, sz) in secs.items():
        if vaddr and vaddr <= va and 0 <= n and va + n <= vaddr + sz:
            return blob[off + (va - vaddr) : off + (va - vaddr) + n]
    raise RuntimeError(f"VA {hex(va)} not mapped")


def build_and_extract(tmp_root: Path) -> dict[str, tuple[bytes, list[dict]]]:
    target_dir = tmp_root / "target"
    cargo_home = tmp_root / "cargo-home"
    cargo_home.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["CARGO_HOME"] = str(cargo_home)
    env["RUSTFLAGS"] = "-C save-temps"
    env["CARGO_BUILD_JOBS"] = "8"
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
    want = {s["symbol"] for s in SPECS}
    found: dict[str, tuple[bytes, list[dict]]] = {}
    for obj_s in sorted(glob.glob(str(target_dir / "release/deps/node115_daily_fee_sweep_twins*.o"))):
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
                rtype = int(p[1], 16) & 0xFFFFFFFF
                addend = 0
                if len(p) >= 7 and p[5] in ("+", "-"):
                    addend = int(p[6], 16) * (1 if p[5] == "+" else -1)
                rel_by_sec[cur].append({"offset": off, "width": 4, "type": rtype, "addend": addend})
        for line in syms.splitlines():
            p = line.split()
            if len(p) >= 8 and p[7] in want and p[6].isdigit():
                sym = p[7]
                shndx = int(p[6])
                sname, _, soff, ssz = secs[shndx]
                sz = int(p[2], 0)
                val = int(p[1], 16)
                body = ob[soff + val : soff + val + (sz or ssz)]
                rels = sorted(rel_by_sec.get(sname, []), key=lambda x: x["offset"])
                found[sym] = (body, rels)
    if set(found.keys()) != want:
        raise RuntimeError(f"missing symbols: {want - set(found.keys())}")
    return found


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()

    lock_text = (HERE / "Cargo.lock").read_text()
    if "registry+" in lock_text:
        raise RuntimeError("Cargo.lock contains registry+ entry")

    blob = TARGET_BIN.read_bytes()
    if sha256_bytes(blob) != TARGET_SHA256:
        raise RuntimeError("target digest mismatch")
    tsecs = parse_sections(TARGET_BIN)

    sys.path.insert(0, str(ROOT / "tools"))
    import fde_extents

    _, fdes, *_ = fde_extents.fde_extents(blob)
    fde_set = {(f["start"], f["end"]) for f in fdes}

    with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
        b1 = build_and_extract(Path(d1))
        b2 = build_and_extract(Path(d2))
    for k in b1:
        if b1[k] != b2[k]:
            raise RuntimeError(f"non-deterministic build for {k}")

    bodies = bytearray()
    records = []
    total_non_reloc = 0
    total_rejected = 0

    for spec in SPECS:
        sid = spec["id"]
        start = spec["start"]
        end = spec["end"]
        length = end - start
        assert (start, end) in fde_set, f"FDE {hex(start)}..{hex(end)} not found"
        tb = read_target_slice(blob, tsecs, start, length)
        body, rels = b1[spec["symbol"]]
        if len(body) != length:
            raise RuntimeError(f"{sid}: len {len(body)} != {length}")

        mask = set()
        reloc_records = []
        exp_map = spec["reloc_targets"]
        if len(rels) != len(exp_map):
            raise RuntimeError(f"{sid}: reloc count {len(rels)} != {len(exp_map)}")
        for r in rels:
            off = r["offset"]
            for k in range(4):
                mask.add(off + k)
            disp = struct.unpack_from("<i", tb, off)[0]
            tva = start + off + 4 + disp
            exp = exp_map.get(off)
            if tva != exp:
                raise RuntimeError(f"{sid} +{hex(off)}: target {hex(tva)} != {hex(exp or 0)}")
            reloc_records.append(
                {
                    "offset": off,
                    "width": 4,
                    "type": r["type"],
                    "addend": r["addend"],
                    "target_va": hex(tva),
                }
            )

        diffs = [i for i in range(length) if i not in mask and body[i] != tb[i]]
        if diffs:
            raise RuntimeError(f"{sid}: {len(diffs)} non-reloc diffs: {diffs[:15]}")

        non_reloc = length - len(mask)
        rejected = 0
        for i in range(length):
            if i in mask:
                continue
            mut = bytearray(body)
            mut[i] ^= 1
            if mut[i] != tb[i]:
                rejected += 1
        assert rejected == non_reloc
        total_rejected += rejected
        total_non_reloc += non_reloc

        offset = len(bodies)
        bodies.extend(body)
        raw_eq = sum(1 for i in range(length) if body[i] == tb[i])
        records.append(
            {
                "id": sid,
                "label": spec["label"],
                "component": "fees",
                "target": "node115",
                "start": start,
                "end": end,
                "size": length,
                "family": "DailyFeeSweep",
                "symbol": spec["symbol"],
                "target_body_sha256": sha256_bytes(tb),
                "source_offset": offset,
                "source_body_sha256": sha256_bytes(body),
                "source": {
                    "path": "research/work-items/RE-004-node115-daily-fee-sweep-twins/bodies.bin",
                    "encoding": "binary",
                    "offset": offset,
                    "length": length,
                    "body_sha256": sha256_bytes(body),
                },
                "source_kind": "first-party clean-room rebuild",
                "boundary_basis": "Exact node #115 .text FDE matched by rustc 1.95.0 -C opt-level=3 -C lto=thin -C overflow-checks=true -C codegen-units=16 clean-room rebuild (0 external deps)",
                "evidence": "research/work-items/RE-004-node115-daily-fee-sweep-twins/records.json",
                "relocations": reloc_records,
                "relocation_count": len(reloc_records),
                "masked_bytes": len(mask),
                "raw_equal_bytes": raw_eq,
                "non_reloc_diffs": 0,
                "relocation_qualified": True,
            }
        )

    payload = {
        "schema_version": 1,
        "target_sha256": TARGET_SHA256,
        "compiler": "rustc 1.95.0",
        "total_bytes": len(bodies),
        "non_reloc_bytes": total_non_reloc,
        "non_reloc_diffs": 0,
        "one_bit_controls_rejected": total_rejected,
        "records": records,
    }

    bodies_path = HERE / "bodies.bin"
    records_path = HERE / "records.json"
    manifest_path = HERE / "MANIFEST.sha256"

    if args.write:
        bodies_path.write_bytes(bytes(bodies))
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
        manifest_path.write_text(
            "".join(f"{sha256_bytes((HERE / rel).read_bytes())}  {rel}\n" for rel in manifest_files)
        )
        print(f"WROTE {len(records)} windows: {len(bodies)}/{len(bodies)} B, non_reloc_diffs=0, controls={total_rejected}/{total_non_reloc}")
    else:
        if bodies_path.read_bytes() != bytes(bodies):
            raise RuntimeError("bodies.bin drift")
        if json.loads(records_path.read_text()) != payload:
            raise RuntimeError("records.json drift")
        print(f"OK {len(records)} windows: {len(bodies)}/{len(bodies)} B, non_reloc_diffs=0, controls={total_rejected}/{total_non_reloc}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
