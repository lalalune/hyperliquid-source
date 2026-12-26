#!/usr/bin/env python3
"""RE-004 #3913 node #115: verify the 26 compiled fees closure data objects (1,159 B, pure stdlib).

Static parsing only; never executes artifacts/node/115/hl-node.
Usage:
  python3 -B verify.py --check       verify committed records.json + data.bin + shard
  python3 -B verify.py --self-test   --check plus 6 fail-closed negative controls
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD_REL = "research/data-windows/agy-fees-closure-data.json"


def check(ok: bool, msg: str) -> None:
    if not ok:
        raise ValueError(f"FAIL: {msg}")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def parse_node(root: Path):
    raw = (root / TARGET_REL).read_bytes()
    check(sha256_bytes(raw) == TARGET_SHA256, "target SHA-256 mismatch")
    e_shoff, = struct.unpack_from("<Q", raw, 40)
    e_shent, e_shnum, e_shstr = struct.unpack_from("<HHH", raw, 58)
    shstr_off = struct.unpack_from("<Q", raw, e_shoff + e_shstr * e_shent + 24)[0]
    secs = {}
    for i in range(e_shnum):
        o = e_shoff + i * e_shent
        no, stype, _flags, va, fo, sz = struct.unpack_from("<IIQQQQ", raw, o)
        nm = raw[shstr_off + no : raw.index(b"\0", shstr_off + no)].decode("ascii", "replace")
        secs[nm] = dict(address=va, offset=fo, size=sz)
    rela_dyn = {}
    rd = secs[".rela.dyn"]
    for pos in range(rd["offset"], rd["offset"] + rd["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", raw, pos)
        rela_dyn[r_off] = (r_info & 0xFFFFFFFF, r_add)
    return raw, secs, rela_dyn


def check_record_layout(recs: list, total_bytes: int) -> None:
    """Pin data.bin layout: contiguous offsets, distinct ids/addresses, and
    distinct relocation slots per record.

    verify_all() otherwise trusts each record's data_offset and folds
    relocation offsets into a set, so a duplicated relocation entry inflates
    the audited-slot count and shifted/overlapping data_offset slices are
    only caught indirectly by hash luck.
    """
    offset = 0
    for rec in recs:
        check(rec["data_offset"] == offset,
              f"data_offset {rec['data_offset']} != contiguous offset {offset} for {rec['id']}")
        offset += int(rec["size"])
        relocs = list(rec["relocations"] or [])
        if rec["section"] != ".data.rel.ro":
            check(not relocs, f"non-.data.rel.ro record {rec['id']} carries relocations")
        offsets = [r["offset"] for r in relocs]
        check(len(set(offsets)) == len(offsets), f"duplicate relocation offset in {rec['id']}")
    check(offset == total_bytes, f"record sizes sum to {offset}, not total_bytes {total_bytes}")
    check(len({r["id"] for r in recs}) == len(recs), "record ids are not distinct")
    check(len({int(r["address"]) for r in recs}) == len(recs), "record addresses are not distinct")


def verify_all(root: Path = ROOT, *, flip_idx=None, bad_addend_idx=None, drop_reloc_idx=None, bad_jt_idx=None):
    raw, secs, rela_dyn = parse_node(root)
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    data_bin = (HERE / "data.bin").read_bytes()
    shard = json.loads((root / SHARD_REL).read_text(encoding="utf-8"))
    recs = doc["records"]
    wins = shard["data_windows"]
    check(doc["target_sha256"] == TARGET_SHA256, "records target_sha256 mismatch")
    check(len(recs) == 26 and len(wins) == 26, f"expected 26 records/windows, got {len(recs)}/{len(wins)}")
    check(len(data_bin) == doc["total_bytes"], "data.bin length mismatch")
    check_record_layout(recs, doc["total_bytes"])

    new_spans = []
    reloc_slots = 0
    for idx, (rec, w) in enumerate(zip(recs, wins)):
        va, sz, sec_nm = int(rec["address"]), int(rec["size"]), rec["section"]
        check(w["id"] == rec["id"] and int(w["address"]) == va and int(w["size"]) == sz and w["section"] == sec_nm,
              f"shard/record mismatch at {idx}")
        sec = secs[sec_nm]
        off = sec["offset"] + (va - sec["address"])
        tgt = raw[off : off + sz]
        src = bytearray(data_bin[rec["data_offset"] : rec["data_offset"] + sz])
        if flip_idx == idx:
            src[0] ^= 1
        check(sha256_bytes(tgt) == rec["target_body_sha256"] == w["target_body_sha256"], f"target sha mismatch {va:#x}")
        check(sha256_bytes(bytes(src)) == rec["source_body_sha256"] == w["source"]["body_sha256"], f"source sha mismatch {va:#x}")

        relocs = list(rec["relocations"] or [])
        if drop_reloc_idx == idx:
            relocs = relocs[:-1]
        if bad_addend_idx == idx and relocs:
            relocs = [dict(relocs[0], addend=relocs[0]["addend"] + 1)] + relocs[1:]

        if sec_nm == ".data.rel.ro":
            check(len(relocs) > 0, f"missing relocations for .data.rel.ro {va:#x}")
            mask = set()
            for r in relocs:
                ro, rw, rk, ra = r["offset"], r["width"], r["kind"], r["addend"]
                check(rw == 8 and rk == 8 and ro % 8 == 0 and 0 <= ro and ro + 8 <= sz, f"bad reloc {va:#x}+{ro}")
                check(bytes(src[ro : ro + 8]) == b"\x00" * 8, f"non-zero slot in source {va:#x}+{ro}")
                check(bytes(tgt[ro : ro + 8]) == b"\x00" * 8, f"non-zero slot in target {va:#x}+{ro}")
                check(rela_dyn.get(va + ro) == (8, ra), f".rela.dyn mismatch at {va+ro:#x}")
                mask.update(range(ro, ro + 8))
                reloc_slots += 1
            for k in range(sz):
                if k not in mask:
                    check(src[k] == tgt[k], f"non-reloc byte diff at {va:#x}+{k}")
            # Also ensure no extra .rela.dyn entries inside [va, va+sz)
            for p in range(va, va + sz, 8):
                if p in rela_dyn:
                    check((p - va) in mask, f"unrecorded .rela.dyn slot at {p:#x}")
        else:
            check(bytes(src) == tgt, f"raw byte diff at {va:#x}")
            if "jump_table_block_offsets" in rec:
                fn_va = int(rec["referencing_function"], 0)
                joffs = list(rec["jump_table_block_offsets"])
                if bad_jt_idx == idx:
                    joffs[0] += 1
                check(len(joffs) * 4 == sz, f"jt count mismatch at {va:#x}")
                for k, bo in enumerate(joffs):
                    nv, = struct.unpack_from("<i", tgt, k * 4)
                    check(fn_va + bo - va == nv, f"jt entry mismatch at {va:#x}+{k*4}")
        new_spans.append((va, va + sz))

    # Verify 0 overlaps with ALL data windows in research/data-windows.json + shards!
    dw = json.loads((root / "research/data-windows.json").read_text(encoding="utf-8"))
    check(SHARD_REL in dw["shards"], "shard not listed in research/data-windows.json")
    check(dw["evidence_sha256"].get(SHARD_REL) == sha256_bytes((root / SHARD_REL).read_bytes()), "shard sha256 not pinned")
    other_spans = []
    for w in dw.get("data_windows", []):
        if w.get("target") in (None, "node115"):
            s = int(w["address"], 0) if isinstance(w["address"], str) else int(w["address"])
            other_spans.append((s, s + int(w["size"])))
    for sp in dw.get("shards", []):
        if sp == SHARD_REL:
            continue
        sd = json.loads((root / sp).read_text(encoding="utf-8"))
        for w in sd.get("data_windows", []) + sd.get("windows", []):
            if w.get("target") in (None, "node115") and "address" in w and "size" in w:
                s = int(w["address"], 0) if isinstance(w["address"], str) else int(w["address"])
                other_spans.append((s, s + int(w["size"])))
    new_spans.sort()
    for i in range(1, len(new_spans)):
        check(new_spans[i][0] >= new_spans[i - 1][1], f"internal overlap {new_spans[i-1]} vs {new_spans[i]}")
    for ns, ne in new_spans:
        for os_, oe in other_spans:
            if ns < oe and os_ < ne:
                raise ValueError(f"FAIL: overlap with existing data window [{ns:#x},{ne:#x}) vs [{os_:#x},{oe:#x})")
    return len(recs), len(data_bin), reloc_slots


def self_test(root: Path = ROOT):
    n, nb, nrel = verify_all(root)
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    recs = doc["records"]
    str_i = next(i for i, r in enumerate(recs) if r["section"] == ".rodata" and "jump_table_block_offsets" not in r)
    jt_i = next(i for i, r in enumerate(recs) if "jump_table_block_offsets" in r)
    rel_i = next(i for i, r in enumerate(recs) if r["section"] == ".data.rel.ro")
    controls = [
        ("flip_rodata_string", dict(flip_idx=str_i)),
        ("flip_rodata_jump_table", dict(flip_idx=jt_i)),
        ("flip_relro_byte", dict(flip_idx=rel_i)),
        ("bad_rela_dyn_addend", dict(bad_addend_idx=rel_i)),
        ("drop_relro_reloc", dict(drop_reloc_idx=rel_i)),
        ("bad_jump_table_offset", dict(bad_jt_idx=jt_i)),
    ]
    rejected = 0
    for name, kw in controls:
        try:
            verify_all(root, **kw)
        except ValueError:
            rejected += 1
        else:
            raise AssertionError(f"negative control {name} was NOT rejected!")
    print(f"SELF-TEST PASS: {n} data objects ({nb} B raw-equal, {nrel} .rela.dyn slots audited, 0 overlaps, {rejected}/{len(controls)} controls rejected)")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        self_test()
    else:
        n, nb, nrel = verify_all()
        print(f"CHECK PASS: {n} data objects ({nb} B raw-equal, {nrel} .rela.dyn slots audited, 0 overlaps)")


if __name__ == "__main__":
    main()
