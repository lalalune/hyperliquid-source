#!/usr/bin/env python3
"""RE-011 node #115: verify the 30 net-new compiled evm-rpc closure data objects (865 B, pure stdlib).

Static parsing only; never executes artifacts/node/115/hl-node.
Usage:
  python3 -B verify.py --check           verify committed records.json + data.bin + shard
  python3 -B verify.py --self-test       --check plus 7 fail-closed negative controls
  python3 -B verify.py --require-wired   also require shard registration & pinning in research/data-windows.json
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
SHARD_REL = "research/data-windows/agy-evmrpc-closure-data.json"
EXPECTED_RECORDS = 30
EXPECTED_RODATA = 24
EXPECTED_RELRO = 6
EXPECTED_JTS = 8
EXPECTED_BYTES = 865
EXPECTED_RELA_SLOTS = 15


def _strict_object_pairs_221_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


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


def verify_all(
    root: Path = ROOT,
    *,
    require_wired: bool = False,
    flip_idx=None,
    bad_addend_idx=None,
    drop_reloc_idx=None,
    bad_jt_idx=None,
):
    raw, secs, rela_dyn = parse_node(root)
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"), object_pairs_hook=_strict_object_pairs_221_0104)
    data_bin = (HERE / "data.bin").read_bytes()
    shard_path = root / SHARD_REL
    shard_raw = shard_path.read_bytes()
    shard = json.loads(shard_raw.decode("utf-8"))
    recs = doc["records"]
    wins = shard["data_windows"]

    check(doc["target_sha256"] == TARGET_SHA256, "records target_sha256 mismatch")
    check(doc["component"] == "evm-rpc", "records component mismatch")
    check(shard.get("schema_version") == 1 and shard.get("windows") == [], "shard header mismatch")
    check(len(recs) == EXPECTED_RECORDS and len(wins) == EXPECTED_RECORDS,
          f"expected {EXPECTED_RECORDS} records/windows, got {len(recs)}/{len(wins)}")
    check(len(data_bin) == doc["total_bytes"] == EXPECTED_BYTES,
          f"data.bin length mismatch: {len(data_bin)} vs {doc['total_bytes']} vs {EXPECTED_BYTES}")

    new_spans = []
    new_ids = set()
    reloc_slots = 0
    ro_cnt = 0
    rel_cnt = 0
    jt_cnt = 0

    for idx, (rec, w) in enumerate(zip(recs, wins)):
        va, sz, sec_nm = int(rec["address"]), int(rec["size"]), rec["section"]
        check(
            w["id"] == rec["id"]
            and w["component"] == "evm-rpc"
            and w["target"] == "node115"
            and int(w["address"]) == va
            and int(w["size"]) == sz
            and w["section"] == sec_nm,
            f"shard/record mismatch at {idx}",
        )
        check(w["id"] not in new_ids, f"duplicate id {w['id']}")
        new_ids.add(w["id"])

        sec = secs[sec_nm]
        off = sec["offset"] + (va - sec["address"])
        tgt = raw[off : off + sz]
        src = bytearray(data_bin[rec["data_offset"] : rec["data_offset"] + sz])
        if flip_idx == idx:
            src[0] ^= 1
        check(sha256_bytes(tgt) == rec["target_body_sha256"] == w["target_body_sha256"], f"target sha mismatch {va:#x}")
        check(sha256_bytes(bytes(src)) == rec["source_body_sha256"] == w["source"]["body_sha256"], f"source sha mismatch {va:#x}")
        check(w["source"]["offset"] == rec["data_offset"] and w["source"]["length"] == sz, f"source span mismatch {va:#x}")

        relocs = list(rec["relocations"] or [])
        if drop_reloc_idx == idx:
            relocs = relocs[:-1]
        if bad_addend_idx == idx and relocs:
            relocs = [dict(relocs[0], addend=relocs[0]["addend"] + 1)] + relocs[1:]

        if sec_nm == ".data.rel.ro":
            rel_cnt += 1
            check(len(relocs) > 0, f"missing relocations for .data.rel.ro {va:#x}")
            check(
                isinstance(w["relocations"], dict)
                and w["relocations"].get("pointer") == ["records", idx, "relocations"],
                f"bad relocation pointer in shard at {idx}",
            )
            mask = set()
            for r in relocs:
                ro, rw, rk, ra = r["offset"], r["width"], r["kind"], r["addend"]
                check(rw == 8 and rk == 8 and ro % 8 == 0 and 0 <= ro and ro + 8 <= sz, f"bad reloc {va:#x}+{ro}")
                check(bytes(src[ro : ro + 8]) == b"\x00" * 8, f"non-zero slot in source {va:#x}+{ro}")
                check(bytes(tgt[ro : ro + 8]) == b"\x00" * 8, f"non-zero slot in target {va:#x}+{ro}")
                check(rela_dyn.get(va + ro) == (8, ra), f".rela.dyn mismatch at {va+ro:#x}")
                mask.update(range(ro, ro + 8))
                reloc_slots += 1
            check(len(mask) < sz, f"all-pointer table with no non-reloc bytes at {va:#x}")
            for k in range(sz):
                if k not in mask:
                    check(src[k] == tgt[k], f"non-reloc byte diff at {va:#x}+{k}")
            for p in range(va, va + sz):
                if p in rela_dyn:
                    check((p - va) in mask, f"unrecorded .rela.dyn slot at {p:#x}")
        else:
            ro_cnt += 1
            check(w["relocations"] is None and rec["relocations"] is None, f"unexpected relocations for {sec_nm} {va:#x}")
            check(bytes(src) == tgt, f"raw byte diff at {va:#x}")
            if "jump_table_block_offsets" in rec:
                jt_cnt += 1
                fn_va = int(rec["referencing_function"], 0)
                joffs = list(rec["jump_table_block_offsets"])
                if bad_jt_idx == idx:
                    joffs[0] += 1
                check(len(joffs) * 4 == sz, f"jt count mismatch at {va:#x}")
                for k, bo in enumerate(joffs):
                    nv, = struct.unpack_from("<i", tgt, k * 4)
                    check(fn_va + bo - va == nv, f"jt entry mismatch at {va:#x}+{k*4}")
        new_spans.append((va, va + sz))

    check(ro_cnt == EXPECTED_RODATA and rel_cnt == EXPECTED_RELRO and jt_cnt == EXPECTED_JTS,
          f"count mismatch ro={ro_cnt} relro={rel_cnt} jt={jt_cnt}")
    check(reloc_slots == EXPECTED_RELA_SLOTS, f"expected {EXPECTED_RELA_SLOTS} reloc slots, got {reloc_slots}")

    # Verify 0 overlaps with ALL existing data windows in research/data-windows.json + shards!
    dw = json.loads((root / "research/data-windows.json").read_text(encoding="utf-8"))
    wired = SHARD_REL in dw.get("shards", [])
    if require_wired:
        check(wired, "shard not listed in research/data-windows.json")
    if wired:
        pinned = dw.get("evidence_sha256", {})
        for rel in (
            "research/work-items/RE-011-node115-agy-evmrpc-data-closure/data.bin",
            "research/work-items/RE-011-node115-agy-evmrpc-data-closure/records.json",
        ):
            if rel in pinned:
                check(pinned[rel] == sha256_bytes((root / rel).read_bytes()), f"evidence digest mismatch: {rel}")
        if SHARD_REL in pinned:
            check(pinned[SHARD_REL] == sha256_bytes(shard_raw), "shard sha256 mismatch in research/data-windows.json")

    other_spans = []
    other_ids = set()
    for w in dw.get("data_windows", []):
        if w.get("target") in (None, "node115"):
            s = int(w["address"], 0) if isinstance(w["address"], str) else int(w["address"])
            other_spans.append((s, s + int(w["size"])))
            other_ids.add(w["id"])
    for sp in dw.get("shards", []):
        if sp == SHARD_REL:
            continue
        sd = json.loads((root / sp).read_text(encoding="utf-8"))
        for w in sd.get("data_windows", []) + sd.get("windows", []):
            if w.get("target") in (None, "node115") and "address" in w and "size" in w:
                s = int(w["address"], 0) if isinstance(w["address"], str) else int(w["address"])
                other_spans.append((s, s + int(w["size"])))
                other_ids.add(w["id"])

    check(not (new_ids & other_ids), f"duplicate window IDs across shards: {sorted(new_ids & other_ids)[:5]}")
    new_spans.sort()
    for i in range(1, len(new_spans)):
        check(new_spans[i][0] >= new_spans[i - 1][1], f"internal overlap {new_spans[i-1]} vs {new_spans[i]}")
    for ns, ne in new_spans:
        for os_, oe in other_spans:
            if ns < oe and os_ < ne:
                raise ValueError(f"FAIL: overlap with existing data window [{ns:#x},{ne:#x}) vs [{os_:#x},{oe:#x})")
    return len(recs), len(data_bin), reloc_slots, wired


def self_test(root: Path = ROOT, *, require_wired: bool = False):
    n, nb, nrel, wired = verify_all(root, require_wired=require_wired)
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    recs = doc["records"]
    fmt_i = next(i for i, r in enumerate(recs) if "format_args!" in r["label"])
    str_i = next(i for i, r in enumerate(recs) if r["section"] == ".rodata" and "jump_table_block_offsets" not in r and "format_args!" not in r["label"])
    jt_i = next(i for i, r in enumerate(recs) if "jump_table_block_offsets" in r)
    rel_i = next(i for i, r in enumerate(recs) if r["section"] == ".data.rel.ro")
    controls = [
        ("flip_rodata_format_template", dict(flip_idx=fmt_i)),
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
            verify_all(root, require_wired=require_wired, **kw)
        except ValueError:
            rejected += 1
        else:
            raise AssertionError(f"negative control {name} was NOT rejected!")
    wtag = "wired" if wired else "pre-wire"
    print(f"SELF-TEST PASS: {n} data objects ({nb} B raw-equal, {nrel} .rela.dyn slots audited, 0 overlaps, {wtag}, {rejected}/{len(controls)} controls rejected)")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--require-wired", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        self_test(require_wired=args.require_wired)
    else:
        n, nb, nrel, wired = verify_all(require_wired=args.require_wired)
        wtag = "wired" if wired else "pre-wire"
        print(f"CHECK PASS: {n} data objects ({nb} B raw-equal, {nrel} .rela.dyn slots audited, 0 overlaps, {wtag})")


if __name__ == "__main__":
    main()
