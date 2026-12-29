#!/usr/bin/env python3
"""RE-004 #3913: rebuild three zero-relocation raw-equal fees FDEs from Rust 1.95.0.

Targets in artifacts/node/115/hl-node (SHA-256 a6e2897c...67b5301):
- 0x3d25c00..0x3d25c32 (50 B):  spot_default (0 relocations, 50/50 raw-equal)
- 0x44e9f40..0x44e9f8d (77 B):  perp_default (0 relocations, 77/77 raw-equal)
- 0x36e1b90..0x36e1bff (111 B): chain3_and_then_or_clear (0 relocations, 111/111 raw-equal)

    python3 research/work-items/RE-004-node115-defaults-and-chain-next/verify.py [--write]

Without --write, compiles twice to verify determinism, verifies 100% raw byte equality and
exact .eh_frame FDE extents against hl-node, rejects every 1-bit corruption across all 238 B,
and checks bodies.bin & records.json match the fresh build. No target execution.
"""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from byte_progress import require  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BINARY = ROOT / "artifacts/node/115/hl-node"
SOURCE = HERE / "lib.rs"
FLAGS = ["--crate-type=lib", "--edition=2021", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=on"]

UNITS = [
    ("node115-fees-spot-default-3d25c00", "spot_default", "SpotUserState::default (0x3d25c00)", 0x3D25C00, 0x3D25C32),
    ("node115-fees-perp-default-44e9f40", "perp_default", "PerpUserState::default (0x44e9f40)", 0x44E9F40, 0x44E9F8D),
    ("node115-fees-rate-chain-next-36e1b90", "chain3_and_then_or_clear",
     "core::iter::Chain<Chain<Iter<f64>,Iter<f64>>,Iter<f64>> and_then_or_clear (0x36e1b90)", 0x36E1B90, 0x36E1BFF),
]


def build_once(tmp: Path, tag: str) -> dict[str, tuple[str, bytes, int]]:
    out = tmp / f"out_{tag}.o"
    subprocess.run(["rustc", "+1.95.0", *FLAGS, str(SOURCE), "-o", str(out)], check=True)
    blob = out.read_bytes()
    secs = sections(blob)
    rela_names = {s["name"] for s in secs if s["name"].startswith(".rela.text.")}
    found = {}
    for _, sym, _, _, _ in UNITS:
        matches = [s for s in secs if s["name"].startswith(".text.") and sym in s["name"]]
        require(len(matches) == 1, f"expected 1 .text section for {sym}, got {len(matches)}")
        sec = matches[0]
        rel_name = ".rela" + sec["name"]
        require(rel_name not in rela_names, f"unexpected relocations on {sym}: {rel_name}")
        found[sym] = (sec["name"], blob[sec["offset"]:sec["offset"] + sec["size"]], 0)
    return found


def check(write: bool = False) -> dict:
    blob = BINARY.read_bytes()
    require(sha256(blob).hexdigest() == SHA, "hl-node SHA-256 mismatch")
    secs = sections(blob)
    text = next(s for s in secs if s["name"] == ".text")
    fdes = {r["start"]: r["end"] for r in eh_frame_records(blob, secs)[1]}

    with tempfile.TemporaryDirectory(prefix="fees_wave1_") as td:
        tmp = Path(td)
        b1 = build_once(tmp, "a")
        b2 = build_once(tmp, "b")
        require(b1 == b2, "non-deterministic rustc 1.95.0 build")

    bodies = bytearray()
    records = []
    controls_rejected = 0
    for wid, sym, label, start, end in UNITS:
        require(fdes.get(start) == end, f"FDE extent mismatch at {start:#x}")
        sec_name, compiled, n_rel = b1[sym]
        target = blob[text["offset"] + (start - text["address"]):text["offset"] + (end - text["address"])]
        require(len(compiled) == len(target) == end - start, f"size mismatch for {sym}")
        require(compiled == target, f"byte mismatch for {sym}")
        for i in range(len(target)):
            corrupted = bytearray(target)
            corrupted[i] ^= 1
            require(bytes(corrupted) != compiled, f"corruption not rejected at {sym}+{i}")
            controls_rejected += 1
        offset = len(bodies)
        bodies.extend(compiled)
        digest = sha256(compiled).hexdigest()
        records.append({
            "id": wid,
            "symbol": sec_name,
            "label": label,
            "start": start,
            "end": end,
            "length": len(compiled),
            "offset": offset,
            "relocations": n_rel,
            "raw_equal_bytes": len(compiled),
            "target_body_sha256": digest,
            "source_body_sha256": digest,
        })

    summary = {
        "schema_version": 1,
        "target_sha256": SHA,
        "compiler": "rustc 1.95.0",
        "flags": FLAGS,
        "total_bytes": len(bodies),
        "raw_equal_bytes": len(bodies),
        "one_bit_controls_rejected": controls_rejected,
        "bodies_sha256": sha256(bodies).hexdigest(),
        "windows": records,
    }
    rec_text = json.dumps(summary, indent=2) + "\n"
    bodies_path = HERE / "bodies.bin"
    records_path = HERE / "records.json"
    if write:
        bodies_path.write_bytes(bodies)
        records_path.write_text(rec_text, encoding="utf-8")
    require(bodies_path.read_bytes() == bytes(bodies), "bodies.bin differs from fresh build")
    require(records_path.read_text(encoding="utf-8") == rec_text, "records.json differs from fresh build")
    return summary


if __name__ == "__main__":
    print(json.dumps(check("--write" in sys.argv[1:]), indent=2))
