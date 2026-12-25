#!/usr/bin/env python3
"""Verify RE-002-i11390-sort48-quicksort-drift against Linux x86-64 node #115."""
from __future__ import annotations

import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

import byte_progress

PKT = Path(__file__).resolve().parent
TARGET_ELF = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD_REL = "research/byte-windows/dep-rust-core-i11390-sort48.json"
REG_PATH = ROOT / "research/byte-windows.json"
SHARD_PATH = ROOT / SHARD_REL


def _load_elf_helpers(elf_bytes: bytes):
    e_phoff = struct.unpack_from("<Q", elf_bytes, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf_bytes, 54)
    pt_loads = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz, _memsz, _align = struct.unpack_from(
            "<IIQQQQQQ", elf_bytes, off
        )
        if p_type == 1:
            pt_loads.append((p_vaddr, p_filesz, p_offset))

    def read_vaddr(vaddr: int, length: int) -> bytes:
        for va, fs, fo in pt_loads:
            if va <= vaddr and vaddr + length <= va + fs:
                start = fo + (vaddr - va)
                return elf_bytes[start : start + length]
        raise ValueError(f"vaddr {hex(vaddr)}+{length} outside PT_LOAD")

    e_shoff = struct.unpack_from("<Q", elf_bytes, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf_bytes, 58)
    secs = [
        struct.unpack_from("<IIQQQQIIQQ", elf_bytes, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr_off = secs[e_shstrndx][4]

    def shname(idx: int) -> str:
        end = elf_bytes.index(b"\x00", shstr_off + idx)
        return elf_bytes[shstr_off + idx : end].decode()

    got_targets = {}
    for s in secs:
        if shname(s[0]) == ".rela.dyn":
            off, sz, entsz = s[4], s[5], s[9]
            for p in range(off, off + sz, entsz):
                r_off, r_info, r_add = struct.unpack_from("<QQq", elf_bytes, p)
                if (r_info & 0xFFFFFFFF) == 8:
                    got_targets[r_off] = r_add

    return read_vaddr, got_targets


def verify_registry() -> dict:
    doc = json.loads((PKT / "records.json").read_text())
    bodies = (PKT / "bodies.bin").read_bytes()
    bodies_sha = hashlib.sha256(bodies).hexdigest()
    records_sha = hashlib.sha256((PKT / "records.json").read_bytes()).hexdigest()
    assert doc["target_sha256"] == TARGET_SHA256
    assert doc["bodies_bin_sha256"] == bodies_sha
    assert doc["total_bytes"] == len(bodies) == 4676

    reg = json.loads(REG_PATH.read_text())
    assert SHARD_REL in reg["shards"], f"{SHARD_REL} missing from byte-windows.json shards"
    assert reg["evidence_sha256"]["research/work-items/RE-002-i11390-sort48-quicksort-drift/bodies.bin"] == bodies_sha
    assert reg["evidence_sha256"]["research/work-items/RE-002-i11390-sort48-quicksort-drift/records.json"] == records_sha

    shard = json.loads(SHARD_PATH.read_text())
    assert len(shard["windows"]) == len(doc["records"]) == 2
    rec_path = (PKT / "records.json").relative_to(ROOT).as_posix()
    for i, (live_w, rec) in enumerate(zip(shard["windows"], doc["records"])):
        assert (rec["start"], rec["end"]) == (live_w["start"], live_w["end"])
        assert live_w["target_body_sha256"] == rec["target_body_sha256"]
        w = live_w
        while w.get("evidence") != rec_path and "prior_candidate" in w:
            w = w["prior_candidate"]
        assert w["relocations"] == {
            "path": rec_path,
            "pointer": ["records", i, "relocations"],
        }
        assert (rec["start"], rec["end"]) == (w["start"], w["end"])
        assert rec["source_offset"] == w["source"]["offset"]
        assert rec["source_body_sha256"] == w["source"]["body_sha256"]
        assert w["id"] == rec["id"]
        assert w["start"] == int(rec["target_start"], 16)
        assert w["end"] == int(rec["target_end"], 16)
        assert w["source"]["offset"] == rec["body_offset"]
        assert w["source"]["length"] == rec["length"]
        assert w["source"]["body_sha256"] == rec["body_sha256"]
        assert w["target_body_sha256"] == rec["target_body_sha256"]
        chunk = bodies[rec["body_offset"] : rec["body_offset"] + rec["length"]]
        assert hashlib.sha256(chunk).hexdigest() == rec["body_sha256"]
    return doc


def verify_against_target(doc: dict | None = None) -> dict:
    if doc is None:
        doc = verify_registry()
    if not TARGET_ELF.exists():
        raise FileNotFoundError(f"Missing target binary {TARGET_ELF}")
    elf_bytes = TARGET_ELF.read_bytes()
    actual_sha = hashlib.sha256(elf_bytes).hexdigest()
    assert actual_sha == TARGET_SHA256, f"Target SHA-256 mismatch: {actual_sha}"

    read_vaddr, got_targets = _load_elf_helpers(elf_bytes)
    bodies = (PKT / "bodies.bin").read_bytes()

    fde_path = ROOT / "work/index/node-115-fde.tsv"
    fdes = {}
    if fde_path.exists():
        with fde_path.open() as fh:
            for line in fh:
                if line.startswith("0x"):
                    parts = line.strip().split("\t")
                    fdes[int(parts[0], 16)] = int(parts[1], 16)

    total_bytes = 0
    total_raw = 0
    total_non_reloc = 0
    total_relocs = 0
    controls_rejected = 0

    for rec in doc["records"]:
        start = int(rec["target_start"], 16)
        end = int(rec["target_end"], 16)
        length = rec["length"]
        assert end - start == length
        if fdes:
            assert fdes.get(start) == end, f"FDE mismatch for {hex(start)}"

        src = bodies[rec["body_offset"] : rec["body_offset"] + length]
        tgt = read_vaddr(start, length)
        assert hashlib.sha256(tgt).hexdigest() == rec["target_body_sha256"]

        res = byte_progress.compare(src, tgt, rec["relocations"])
        assert res["relocation_qualified"], f"Non-reloc diffs for {rec['id']}: {res['non_relocation_difference_offsets']}"
        assert res["raw_equal_bytes"] == rec["raw_equal_bytes"]
        assert res["relocation_bytes"] == rec["relocation_bytes"]
        assert res["non_relocation_bytes"] == rec["non_relocation_bytes"]
        assert res["equal_non_relocation_bytes"] == rec["equal_non_relocation_bytes"]

        # Verify every recorded relocation destination and GOT entry
        for rel in rec["relocations"]:
            ro = rel["offset"]
            disp = struct.unpack_from("<i", tgt, ro)[0]
            dest = start + ro + 4 + disp
            assert hex(dest) == rel["target_dest"], f"Reloc dest mismatch at +{hex(ro)}"
            if "target_got_value" in rel:
                assert hex(got_targets[dest]) == rel["target_got_value"], f"GOT value mismatch at {hex(dest)}"

        # Negative control 1: flip one non-relocation byte
        rel_offsets = set()
        for rel in rec["relocations"]:
            rel_offsets.update(range(rel["offset"], rel["offset"] + rel["width"]))
        flip_idx = next(i for i in range(length) if i not in rel_offsets)
        corrupted = bytearray(src)
        corrupted[flip_idx] ^= 0x01
        bad1 = byte_progress.compare(bytes(corrupted), tgt, rec["relocations"])
        assert not bad1["relocation_qualified"], "Bit-flip negative control failed to reject"
        controls_rejected += 1

        # Negative control 2: drop one relocation
        bad2 = byte_progress.compare(src, tgt, rec["relocations"][1:])
        assert not bad2["relocation_qualified"], "Relocation-drop negative control failed to reject"
        controls_rejected += 1

        # Negative control 3: shifted target window (+1)
        shifted_tgt = read_vaddr(start + 1, length)
        bad3 = byte_progress.compare(src, shifted_tgt, rec["relocations"])
        assert not bad3["relocation_qualified"], "Shifted-window negative control failed to reject"
        controls_rejected += 1

        total_bytes += length
        total_raw += res["raw_equal_bytes"]
        total_non_reloc += res["equal_non_relocation_bytes"]
        total_relocs += len(rec["relocations"])

    summary = {
        "work_item": doc["work_item"],
        "windows": len(doc["records"]),
        "total_bytes": total_bytes,
        "raw_equal_bytes": total_raw,
        "non_relocation_equal_bytes": total_non_reloc,
        "non_reloc_diffs": 0,
        "relocations": total_relocs,
        "controls_rejected": controls_rejected,
    }
    return summary


def main() -> int:
    doc = verify_registry()
    summary = verify_against_target(doc)
    print(
        f"VERIFIED {summary['work_item']}: {summary['windows']} windows, "
        f"{summary['total_bytes']} B ({summary['raw_equal_bytes']}/{summary['total_bytes']} raw-equal, "
        f"{summary['non_relocation_equal_bytes']}/{summary['non_relocation_equal_bytes']} non-reloc equal, "
        f"0 diffs, {summary['relocations']} relocs, controls_rejected={summary['controls_rejected']}/6)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
