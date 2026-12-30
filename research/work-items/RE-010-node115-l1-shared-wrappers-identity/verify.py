#!/usr/bin/env python3
"""RE-010 #3914: rebuild three node #115 l1-shared wrapper/initializer FDEs twice and verify bytes.

Never executes either ELF:
  - 0x46e8b90..0x46e90c7 (1,335 B): l1/src/chain_ext.rs 5-key BTreeSet<[u8; 20]> gated static initializer
  - 0x46f40b0..0x46f411d (  109 B): l1/src/chain_ext.rs tag-3 wrapper selector
  - 0x46aa250..0x46aa2d8 (  136 B): l1-shared decimal_scaler w1 USDC 6-digit wrapper
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CARGO = ["cargo", "+1.95.0", "build", "--offline", "--locked", "--release"]

WINDOWS = [
    {
        "id": "node115-i3914-l1-shared-gated-address-set-46e8b90",
        "name": "init_gated5",
        "label": "Five-key BTreeSet<[u8; 20]> gated static initialiser (l1/src/chain_ext.rs, 0x46e8b90)",
        "start": 0x46E8B90,
        "end": 0x46E90C7,
        "relocs": [
            (0x6B, 4, 0x370BED0),
            (0x8A, 2, 0x7DB80A),
            (0x91, 42, 0x64DFB50),
            (0x151, 2, 0x7DB81E),
            (0x158, 42, 0x64DFB50),
            (0x211, 2, 0x7DB832),
            (0x218, 42, 0x64DFB50),
            (0x2D1, 2, 0x7DB846),
            (0x2D8, 42, 0x64DFB50),
            (0x3C7, 4, 0x370BED0),
            (0x42A, 4, 0x370BED0),
            (0x48D, 4, 0x370BED0),
            (0x4F0, 4, 0x370BED0),
            (0x525, 4, 0x392EA10),
            (0x52D, 4, 0x63F0A50),
            (0x533, 41, 0x64DF4C0),
        ],
    },
    {
        "id": "node115-i3914-l1-shared-chain-ext-tag3-wrapper-46f40b0",
        "name": "tag3_wrapper",
        "label": "l1/src/chain_ext.rs tag-3 wrapper selector (0x46f40b0)",
        "start": 0x46F40B0,
        "end": 0x46F411D,
        "relocs": [
            (0x08, 2, 0x64FDBA8),
            (0x13, 2, 0x64FDB90),
            (0x1E, 41, 0x64E5BE8),
            (0x29, 2, 0x64FDB90),
            (0x3F, 2, 0x64FDBA8),
            (0x46, 2, 0x6493680),
            (0x4D, 2, 0x64936A8),
            (0x5D, 41, 0x64DF9F0),
            (0x68, 2, 0x64FDB90),
        ],
    },
    {
        "id": "node115-i3914-l1-shared-decimal-scaler-w1-46aa250",
        "name": "decimal_scaler_w1",
        "label": "l1-shared decimal_scaler w1 USDC 6-digit wrapper (0x46aa250)",
        "start": 0x46AA250,
        "end": 0x46AA2D8,
        "relocs": [
            (0x17, 41, 0x64E6468),
        ],
    },
]


def _strict_object_pairs_213_2104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def read_va(data: bytes, secs: list[dict], va: int, n: int) -> bytes:
    hit = [
        s
        for s in secs
        if s["address"] and s["address"] <= va and va + n <= s["address"] + s["size"] and s["type"] != 8
    ]
    require(len(hit) >= 1, f"unmapped {va:#x}")
    s = hit[0]
    return data[va - s["address"] + s["offset"] : va - s["address"] + s["offset"] + n]


def find_symbols(elf_path: Path) -> dict[str, tuple[int, int]]:
    out = subprocess.check_output(["nm", "-S", str(elf_path)], text=True)
    found: dict[str, tuple[int, int]] = {}
    for ln in out.splitlines():
        parts = ln.split()
        if len(parts) == 4:
            for w in WINDOWS:
                if f"l1_shared_wrappers_probe" in parts[3] and w["name"] in parts[3]:
                    found[w["name"]] = (int(parts[0], 16), int(parts[1], 16))
    return found


def build_once(target_dir: Path) -> bytes:
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["CARGO_BUILD_JOBS"] = env.get("CARGO_BUILD_JOBS", "8")
    subprocess.run(CARGO, cwd=HERE / "probe", env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return (target_dir / "release/l1_shared_wrappers_probe").read_bytes()


def verify_and_build(write: bool) -> dict:
    tgt_path = ROOT / "artifacts/node/115/hl-node"
    tgt_blob = tgt_path.read_bytes()
    require(digest(tgt_blob) == SHA, "target sha256 mismatch")
    tgt_secs = sections(tgt_blob)
    fdes = {r["start"]: r for r in eh_frame_records(tgt_blob, tgt_secs)[1]}

    lock_text = (HERE / "probe/Cargo.lock").read_text()
    require("registry+https" not in lock_text, "probe Cargo.lock must have 0 crates.io registry entries")

    with tempfile.TemporaryDirectory(prefix="l1s_wrap_b1_") as d1, tempfile.TemporaryDirectory(
        prefix="l1s_wrap_b2_"
    ) as d2:
        b1 = build_once(Path(d1))
        b2 = build_once(Path(d2))
        require(b1 == b2, "two offline probe builds differed")
        elf_path = Path(d1) / "release/l1_shared_wrappers_probe"
        syms = find_symbols(elf_path)
        prb_secs = sections(b1)

        bodies = bytearray()
        win_records = []
        for w in WINDOWS:
            name = w["name"]
            start, end = w["start"], w["end"]
            size = end - start
            require(start in fdes and fdes[start]["end"] == end, f"FDE extent mismatch for {name}")
            require(name in syms, f"missing probe symbol {name}")
            pva, psz = syms[name]
            require(psz == size, f"size mismatch for {name}: probe {psz} vs target {size}")

            tb = read_va(tgt_blob, tgt_secs, start, size)
            pb = read_va(b1, prb_secs, pva, psz)

            relocs = []
            for off, rtype, want_tgt in w["relocs"]:
                disp = struct.unpack_from("<i", tb, off)[0]
                actual_tgt = start + off + 4 + disp
                require(actual_tgt == want_tgt, f"{name}+{off:#x}: target {actual_tgt:#x} != {want_tgt:#x}")
                relocs.append({"offset": off, "width": 4, "type": rtype, "addend": -4, "target_va": hex(want_tgt)})

            cmp_res = compare(pb, tb, relocs)
            require(cmp_res["relocation_qualified"], f"non-relocation mismatch on {name}: {cmp_res}")
            non_reloc = size - 4 * len(relocs)
            require(cmp_res["equal_non_relocation_bytes"] == non_reloc, f"compared bytes drift on {name}")

            body_offset = len(bodies)
            bodies.extend(pb)
            win_records.append(
                {
                    "id": w["id"],
                    "name": name,
                    "label": w["label"],
                    "start": hex(start),
                    "end": hex(end),
                    "size": size,
                    "fde": fdes[start],
                    "body_offset": body_offset,
                    "target_body_sha256": digest(tb),
                    "source_body_sha256": digest(pb),
                    "non_reloc_bytes": non_reloc,
                    "relocations": relocs,
                }
            )

    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    rec = {
        "schema_version": 1,
        "work_item": HERE.name,
        "component": "l1-shared",
        "issue": 3914,
        "target_sha256": SHA,
        "rustc": rustc_ver,
        "cargo": " ".join(CARGO),
        "profile": {"opt_level": 2, "lto": False, "codegen_units": 16, "overflow_checks": True},
        "builds": 2,
        "total_bytes": sum(w["size"] for w in win_records),
        "total_non_reloc_bytes": sum(w["non_reloc_bytes"] for w in win_records),
        "bodies_bin_sha256": digest(bytes(bodies)),
        "windows": win_records,
    }

    if write:
        (HERE / "bodies.bin").write_bytes(bytes(bodies))
        (HERE / "records.json").write_text(json.dumps(rec, indent=2) + "\n")
    else:
        require((HERE / "bodies.bin").read_bytes() == bytes(bodies), "bodies.bin drift")
        committed = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_213_2104)
        require(committed["bodies_bin_sha256"] == rec["bodies_bin_sha256"], "records.json bodies sha drift")
        require(len(committed["windows"]) == len(win_records), "window count drift")
        for cw, lw in zip(committed["windows"], win_records):
            require(cw["target_body_sha256"] == lw["target_body_sha256"], f"target sha drift on {cw['name']}")
            require(cw["source_body_sha256"] == lw["source_body_sha256"], f"source sha drift on {cw['name']}")
            require(cw["relocations"] == lw["relocations"], f"relocations drift on {cw['name']}")

    return rec


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    rec = verify_and_build(args.write)
    print(
        f"PASS: {len(rec['windows'])} FDEs ({rec['total_bytes']} B total, "
        f"{rec['total_non_reloc_bytes']}/{rec['total_non_reloc_bytes']} non-reloc bytes equal, 2 deterministic builds)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
