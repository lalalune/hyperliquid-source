#!/usr/bin/env python3
"""Offline verifier and deterministic zero-dep rustc 1.95.0 builder for 3 new node #115 storage FDEs (+543 B)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
FDE_TSV = REPO_ROOT / "work" / "index" / "node-115-fde.tsv"
RECORDS_PATH = PACKET_DIR / "records.json"
BODIES_PATH = PACKET_DIR / "bodies.bin"
REL_BODIES = "research/work-items/RE-009-i3910-storage-btreeset-debug-wave1/bodies.bin"
REL_RECORDS = "research/work-items/RE-009-i3910-storage-btreeset-debug-wave1/records.json"

sys.path.insert(0, str(REPO_ROOT / "tools"))
sys.path.insert(0, str(REPO_ROOT / "research" / "work-items" / "RE-002-node115-std-census"))
import byte_progress  # noqa: E402
from census import object_functions  # noqa: E402
from elf_index import sections  # noqa: E402

EXPECTED_BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_BINARY_SIZE = 105_896_032

TARGETS = [
    (
        0x23377F0,
        0x23378A5,
        "node115-fp-i3910-storage-btreeset-string-debug-23377f0",
        "storage <BTreeSet<String> as core::fmt::Debug>::fmt (CGU 1, 0x23377f0)",
    ),
    (
        0x457DCF0,
        0x457DDA5,
        "node115-fp-i3910-storage-btreeset-string-debug-457dcf0",
        "storage <BTreeSet<String> as core::fmt::Debug>::fmt (CGU 2, 0x457dcf0)",
    ),
    (
        0x5431B10,
        0x5431BC5,
        "node115-fp-i3910-storage-btreeset-string-debug-5431b10",
        "storage <BTreeSet<String> as core::fmt::Debug>::fmt (CGU 3, 0x5431b10)",
    ),
]


def sha256_bytes(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def load_binary() -> tuple[bytes, dict]:
    data = BINARY_PATH.read_bytes()
    if len(data) != EXPECTED_BINARY_SIZE:
        raise AssertionError(f"binary size mismatch: {len(data)} != {EXPECTED_BINARY_SIZE}")
    digest = sha256_bytes(data)
    if digest != EXPECTED_BINARY_SHA256:
        raise AssertionError(f"binary SHA-256 mismatch: {digest} != {EXPECTED_BINARY_SHA256}")
    secs = {s["name"]: s for s in sections(data)}
    return data, secs


def va_to_off(secs: dict, va: int) -> int:
    for sec in secs.values():
        if sec["address"] <= va < sec["address"] + sec["size"]:
            return sec["offset"] + (va - sec["address"])
    raise AssertionError(f"VA {hex(va)} not mapped")


def load_fde_map() -> dict[int, int]:
    fdes: dict[int, int] = {}
    if not FDE_TSV.is_file():
        return fdes
    with FDE_TSV.open("r", encoding="utf-8") as fh:
        fh.readline()
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2:
                fdes[int(parts[0], 16)] = int(parts[1], 16)
    return fdes


def compile_template() -> tuple[str, bytes, list[dict], str]:
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    src = PACKET_DIR / "btreeset_debug.rs"
    with tempfile.TemporaryDirectory(prefix="hl-st-btreeset-dbg-") as tmp:
        out_dir = Path(tmp)
        subprocess.run(
            [
                "rustc", "+1.95.0", "--edition=2021", "--crate-type=bin",
                "-C", "opt-level=3", "-C", "overflow-checks=yes",
                "-C", "lto=thin", "-C", "codegen-units=1", "-C", "save-temps",
                "-o", str(out_dir / "probe"), str(src),
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        # Run built-in Rust unit tests
        test_bin = out_dir / "probe_test"
        subprocess.run(
            ["rustc", "+1.95.0", "--edition=2021", "--test", "-o", str(test_bin), str(src)],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        subprocess.run([str(test_bin)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

        hits = []
        for obj in sorted(out_dir.glob("*.rcgu.o")):
            for syms, body, relocs in object_functions(obj.read_bytes()):
                if len(body) == 181 and len(relocs) == 3 and any("BTreeSet" in s and "Debug" in s for s in syms):
                    rels = [
                        {"offset": off, "size": 4, "type": rtype, "addend": addend}
                        for off, rtype, addend in sorted(relocs)
                    ]
                    hits.append((syms[0], body, rels))
        if len(hits) != 1:
            raise AssertionError(f"expected 1 181B BTreeSet<String>::Debug match, found {len(hits)}")
        sym, body, rels = hits[0]
        return sym, body, rels, rustc_ver


def build_packet(write_files: bool = True) -> tuple[bytes, dict]:
    elf_data, secs = load_binary()
    fdes = load_fde_map()
    sym, body, rels, rustc_ver = compile_template()

    bodies_buf = bytearray()
    records = []
    total_bytes = 0
    total_raw_equal = 0

    for start, end, wid, label in TARGETS:
        length = end - start
        if fdes and (start not in fdes or fdes[start] != end):
            raise AssertionError(f"FDE mismatch {wid}: {hex(start)}..{hex(end)} vs {fdes.get(start)}")
        off = va_to_off(secs, start)
        tgt = elf_data[off : off + length]
        cmp = byte_progress.compare(tgt, body, rels)
        if cmp["non_relocation_difference_offsets"] or not cmp["relocation_qualified"]:
            raise AssertionError(f"{wid}: compare failed {cmp}")
        src_offset = len(bodies_buf)
        bodies_buf.extend(body)
        total_bytes += length
        total_raw_equal += cmp["raw_equal_bytes"]
        records.append({
            "id": wid,
            "label": label,
            "component": "storage",
            "symbol": sym,
            "start": start,
            "end": end,
            "length": length,
            "source_offset": src_offset,
            "source_body_sha256": sha256_bytes(body),
            "target_body_sha256": sha256_bytes(tgt),
            "relocations": rels,
            "raw_equal_bytes": cmp["raw_equal_bytes"],
            "non_relocation_bytes": cmp["non_relocation_bytes"],
            "non_relocation_equal_bytes": cmp["non_relocation_bytes"] - len(cmp["non_relocation_difference_offsets"]),
            "relocation_qualified": cmp["relocation_qualified"],
        })

    bodies_bytes = bytes(bodies_buf)
    doc = {
        "schema_version": 1,
        "packet": "RE-009-i3910-storage-btreeset-debug-wave1",
        "target": {
            "node": 115,
            "path": "artifacts/node/115/hl-node",
            "size": EXPECTED_BINARY_SIZE,
            "sha256": EXPECTED_BINARY_SHA256,
        },
        "compiler": {
            "rustc_version": rustc_ver,
            "flags": "--edition=2021 --crate-type=bin -C opt-level=3 -C overflow-checks=yes -C lto=thin -C codegen-units=1",
        },
        "summary": {
            "window_count": len(records),
            "total_bytes": total_bytes,
            "raw_equal_bytes": total_raw_equal,
            "masked_relocations": sum(len(r["relocations"]) for r in records),
            "non_relocation_differences": 0,
        },
        "bodies_sha256": sha256_bytes(bodies_bytes),
        "records": records,
    }
    if write_files:
        BODIES_PATH.write_bytes(bodies_bytes)
        RECORDS_PATH.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return bodies_bytes, doc


def verify_committed(self_test: bool = False) -> None:
    elf_data, secs = load_binary()
    fdes = load_fde_map()
    doc = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    bodies = BODIES_PATH.read_bytes()
    if sha256_bytes(bodies) != doc["bodies_sha256"]:
        raise AssertionError("bodies.bin sha256 mismatch")
    if doc["target"]["sha256"] != EXPECTED_BINARY_SHA256:
        raise AssertionError("records target sha256 mismatch")

    total_b = 0
    total_raw = 0
    trunc_rej = shift_rej = flip_rej = reloc_shift_rej = 0

    for rec in doc["records"]:
        start, end, length = rec["start"], rec["end"], rec["length"]
        if fdes and (start not in fdes or fdes[start] != end):
            raise AssertionError(f"FDE mismatch {rec['id']}")
        src = bodies[rec["source_offset"] : rec["source_offset"] + length]
        if sha256_bytes(src) != rec["source_body_sha256"]:
            raise AssertionError(f"source_body_sha256 mismatch {rec['id']}")
        off = va_to_off(secs, start)
        tgt = elf_data[off : off + length]
        if sha256_bytes(tgt) != rec["target_body_sha256"]:
            raise AssertionError(f"target_body_sha256 mismatch {rec['id']}")
        cmp = byte_progress.compare(tgt, src, rec["relocations"])
        if cmp["non_relocation_difference_offsets"] or not cmp["relocation_qualified"]:
            raise AssertionError(f"compare failed {rec['id']}: {cmp}")
        total_b += length
        total_raw += cmp["raw_equal_bytes"]

        if self_test:
            if len(src[:-1]) != len(tgt):
                trunc_rej += 1
            scmp = byte_progress.compare(elf_data[off + 4 : off + 4 + length], src, rec["relocations"])
            if scmp["non_relocation_difference_offsets"]:
                shift_rej += 1
            rmask = {r["offset"] + k for r in rec["relocations"] for k in range(r["size"])}
            idx = next(i for i in range(length) if i not in rmask)
            flipped = bytearray(src)
            flipped[idx] ^= 0x01
            if byte_progress.compare(tgt, bytes(flipped), rec["relocations"])["non_relocation_difference_offsets"]:
                flip_rej += 1
            # Shifted relocation mask (+8B) must fail because real reloc bytes become unmasked
            shifted_rels = [dict(r, offset=r["offset"] + 8) for r in rec["relocations"]]
            if byte_progress.compare(tgt, src, shifted_rels)["non_relocation_difference_offsets"]:
                reloc_shift_rej += 1

    if self_test:
        n = len(doc["records"])
        if trunc_rej != n or shift_rej != n or flip_rej != n or reloc_shift_rej != n:
            raise AssertionError(f"negative controls failed: {trunc_rej}/{shift_rej}/{flip_rej}/{reloc_shift_rej}")
        print(
            f"PASS: {n}/{n} FDEs verified ({total_b} B, {total_raw}/{total_b} B raw-equal, "
            f"0 non-reloc diffs); negative controls: {trunc_rej} truncations rejected, "
            f"{shift_rej} +4B shifts rejected, {flip_rej} 1-bit flips rejected, "
            f"{reloc_shift_rej} +8B reloc-mask shifts rejected"
        )
    else:
        print(f"PASS: {len(doc['records'])}/{len(doc['records'])} FDEs verified ({total_b} B, 0 non-reloc diffs)")


def main() -> None:
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--double-build", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.rebuild:
        b1, _ = build_packet(write_files=True)
        if args.double_build:
            b2, _ = build_packet(write_files=False)
            if b1 != b2:
                raise AssertionError("double-build bodies.bin mismatch")
            print(f"DOUBLE-BUILD PASS: bit-identical bodies.bin ({len(b1)} B, sha256={sha256_bytes(b1)})")
    verify_committed(self_test=args.self_test or args.rebuild)


if __name__ == "__main__":
    main()
