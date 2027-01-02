#!/usr/bin/env python3
"""Offline fail-closed verifier for RE-002-i11363-data-objects-harnesses-w1.

Parses Linux x86-64 node #115 statically (never executed), checks all 9,321
registered non-.text data windows (.rodata, .data.rel.ro, .data) via
tools/byte_progress.py::compare_data, verifies pinned SHA-256 digests and
internal non-overlap, and runs 3 negative corruption controls.
"""
import bisect
import hashlib
import json
import struct
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PKT_REL = "research/work-items/RE-002-i11363-data-objects-harnesses-w1"
SHARD_REL = "research/data-windows/i11363-data-objects-harnesses-w1.json"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress


def parse_elf64(data):
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError("Not a little-endian ELF64 binary")
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    raw_secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = struct.unpack_from("<IIQQQQIIQQ", data, off)
        raw_secs.append((sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize))
    shstr_off = raw_secs[e_shstrndx][4]
    shstr_end = shstr_off + raw_secs[e_shstrndx][5]
    shstr = data[shstr_off:shstr_end]
    sections = {}
    for s in raw_secs:
        end = shstr.index(b"\x00", s[0])
        name = shstr[s[0]:end].decode("utf-8", errors="replace")
        if name in sections:
            raise ValueError('duplicate section name: ' + name)
        sections[name] = {
            "name": name, "type": s[1], "flags": s[2],
            "addr": s[3], "offset": s[4], "size": s[5], "entsize": s[9],
        }
    dyn_relocs = {}
    rela = sections[".rela.dyn"]
    ent = rela["entsize"] or 24
    for pos in range(rela["offset"], rela["offset"] + rela["size"], ent):
        r_off, r_info, r_addend = struct.unpack_from("<QQq", data, pos)
        dyn_relocs[r_off] = (r_info & 0xffffffff, r_addend)
    return sections, dyn_relocs


def verify_all(run_controls=True):
    node_bytes = NODE.read_bytes()
    actual_sha = hashlib.sha256(node_bytes).hexdigest()
    if actual_sha != TARGET_SHA:
        raise AssertionError(f"Target SHA mismatch: {actual_sha}")
    sections, dyn_relocs = parse_elf64(node_bytes)
    rela_slots = sorted(dyn_relocs)

    blob = (HERE / "objects.bin").read_bytes()
    blob_sha = hashlib.sha256(blob).hexdigest()
    rec_bytes = (HERE / "records.json").read_bytes()
    rec_sha = hashlib.sha256(rec_bytes).hexdigest()
    rec_doc = json.loads(rec_bytes)
    if rec_doc["target_sha256"] != TARGET_SHA:
        raise AssertionError("records.json target_sha256 mismatch")
    if rec_doc["objects_bin_sha256"] != blob_sha:
        raise AssertionError("objects.bin SHA mismatch vs records.json")

    dw = json.loads((ROOT / "research/data-windows.json").read_text())
    if dw["evidence_sha256"].get(f"{PKT_REL}/objects.bin") != blob_sha:
        raise AssertionError("data-windows.json objects.bin SHA mismatch")
    if dw["evidence_sha256"].get(f"{PKT_REL}/records.json") != rec_sha:
        raise AssertionError("data-windows.json records.json SHA mismatch")
    if SHARD_REL not in dw["shards"]:
        raise AssertionError("Shard not registered in research/data-windows.json")

    shard = json.loads((ROOT / SHARD_REL).read_text())["data_windows"]
    objs = rec_doc["objects"]
    if len(shard) != len(objs) or len(shard) != rec_doc["totals"]["windows"]:
        raise AssertionError("Window count mismatch across shard and records.json")

    prev_end = -1
    by_sec_b, by_sec_n = Counter(), Counter()
    total_relocs = 0
    sample_plain = None
    sample_reloc = None

    for idx, (win, obj) in enumerate(zip(shard, objs)):
        addr = win["address"]
        sz = win["size"]
        sec_name = win["section"]
        if addr < prev_end:
            raise AssertionError(f"Unsorted/overlapping window at index {idx}: 0x{addr:x} < 0x{prev_end:x}")
        prev_end = addr + sz

        sec = sections[sec_name]
        if sec["type"] == 8 or (sec["flags"] & 4):
            raise AssertionError(f"Invalid data section: {sec_name}")
        if not (sec["addr"] <= addr and addr + sz <= sec["addr"] + sec["size"]):
            raise AssertionError(f"Window 0x{addr:x}+{sz} out of {sec_name} bounds")

        off = win["source"]["offset"]
        src = blob[off:off + sz]
        tgt_off = sec["offset"] + (addr - sec["addr"])
        tgt = node_bytes[tgt_off:tgt_off + sz]

        src_sha = hashlib.sha256(src).hexdigest()
        if src_sha != win["source"]["body_sha256"] or src_sha != win["target_body_sha256"]:
            raise AssertionError(f"Body SHA mismatch at 0x{addr:x}")

        if win["relocations"] is None:
            rels = []
            if obj["relocations"]:
                raise AssertionError(f"Expected empty relocations at 0x{addr:x}")
        else:
            ptr = win["relocations"]["pointer"]
            if ptr != ["objects", idx, "relocations"]:
                raise AssertionError(f"Unexpected relocation pointer {ptr} at idx {idx}")
            rels = obj["relocations"]

        lo_i = bisect.bisect_left(rela_slots, addr)
        hi_i = bisect.bisect_left(rela_slots, addr + sz)
        sub_dyn = {s: dyn_relocs[s] for s in rela_slots[lo_i:hi_i]}
        res = byte_progress.compare_data(src, tgt, rels, sub_dyn, addr)
        if not (res["raw_equal"] and res["relocation_qualified"]):
            raise AssertionError(f"Non-equal data window at 0x{addr:x}")

        by_sec_b[sec_name] += sz
        by_sec_n[sec_name] += 1
        total_relocs += len(rels)
        if not rels and sample_plain is None and sz >= 16:
            sample_plain = (src, tgt, rels, sub_dyn, addr)
        if rels and sample_reloc is None:
            sample_reloc = (src, tgt, rels, sub_dyn, addr)

    if sum(by_sec_b.values()) != rec_doc["totals"]["bytes"]:
        raise AssertionError("Total bytes mismatch")
    if total_relocs != rec_doc["totals"]["relocations"]:
        raise AssertionError("Total relocations mismatch")

    controls_ok = 0
    if run_controls:
        # Control 1: 1-bit flip in plain .rodata window must break raw_equal
        src, tgt, rels, sub_dyn, addr = sample_plain
        mut = bytearray(src)
        mut[0] ^= 0x01
        r1 = byte_progress.compare_data(bytes(mut), tgt, rels, sub_dyn, addr)
        if r1["raw_equal"]:
            raise AssertionError("Control 1 failed: flipped byte still raw_equal")
        controls_ok += 1

        # Control 2: dropping a recorded R_X86_64_RELATIVE relocation must raise
        src, tgt, rels, sub_dyn, addr = sample_reloc
        try:
            byte_progress.compare_data(src, tgt, rels[:-1], sub_dyn, addr)
            raise AssertionError("Control 2 failed: missing relocation accepted")
        except ValueError:
            controls_ok += 1

        # Control 3: mutating an R_X86_64_RELATIVE addend must raise
        bad_rels = [dict(r) for r in rels]
        bad_rels[0]["addend"] += 1
        try:
            byte_progress.compare_data(src, tgt, bad_rels, sub_dyn, addr)
            raise AssertionError("Control 3 failed: mutated addend accepted")
        except ValueError:
            controls_ok += 1

    return {
        "windows": len(shard),
        "bytes": sum(by_sec_b.values()),
        "relocations": total_relocs,
        "by_section_bytes": dict(by_sec_b),
        "by_section_windows": dict(by_sec_n),
        "controls_rejected": controls_ok,
    }


def main():
    summary = verify_all(run_controls=True)
    print(
        f"VERIFIED RE-002-i11363-data-objects-harnesses-w1: "
        f"{summary['windows']} windows, {summary['bytes']:,} B raw-equal, "
        f"{summary['relocations']} R_X86_64_RELATIVE relocs, "
        f"sections={summary['by_section_bytes']}, "
        f"controls_rejected={summary['controls_rejected']}/3"
    )


if __name__ == "__main__":
    main()
