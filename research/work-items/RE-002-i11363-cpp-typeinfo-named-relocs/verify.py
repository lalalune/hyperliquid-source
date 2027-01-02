#!/usr/bin/env python3
"""Verify RE-002-i11363-cpp-typeinfo-named-relocs against node #115 and byte_progress.compare_data."""
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PKT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

EXPECTED_TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def require(ok: bool, msg: str) -> None:
    if type(ok) is not bool:
        raise ValueError("require condition must be exact bool")
    if not ok:
        raise ValueError(msg)


def load_dyn(target_bytes: bytes) -> dict:
    secs = {s["name"]: s for s in sections(target_bytes)}
    rela, dynsym, dynstr = secs[".rela.dyn"], secs[".dynsym"], secs[".dynstr"]
    ds_bytes = target_bytes[dynstr["offset"]:dynstr["offset"] + dynstr["size"]]
    dyn = {}
    for off in range(rela["offset"], rela["offset"] + rela["size"], 24):
        slot, info, addend = struct.unpack_from("<QQq", target_bytes, off)
        rt = info & 0xffffffff
        require(slot not in dyn, 'duplicate rela.dyn slot')
        if rt == 1:
            si = info >> 32
            st_name = struct.unpack_from("<I", target_bytes, dynsym["offset"] + si * 24)[0]
            end = ds_bytes.index(b"\x00", st_name)
            dyn[slot] = (1, addend, ds_bytes[st_name:end].decode("ascii"))
        else:
            dyn[slot] = (rt, addend)
    return dyn


def verify_all(target_bytes: bytes, compiled_bytes: bytes, doc: dict) -> dict:
    require(hashlib.sha256(target_bytes).hexdigest() == doc["target_sha256"] == EXPECTED_TARGET_SHA,
            "Target SHA-256 mismatch")
    require(hashlib.sha256(compiled_bytes).hexdigest() == doc["compiled_bin_sha256"],
            "compiled.bin SHA-256 mismatch")
    secs = {s["name"]: s for s in sections(target_bytes)}
    dyn = load_dyn(target_bytes)
    intervals = []
    tot_bytes = 0
    kind1_slots = 0
    by_cat = {}
    for rec in doc["records"]:
        va, sz, src_off, sec_name = rec["address"], rec["size"], rec["source_offset"], rec["section"]
        s = secs[sec_name]
        require(s["address"] <= va and va + sz <= s["address"] + s["size"],
                f"Object {rec['id']} outside {sec_name}")
        fo = s["offset"] + (va - s["address"])
        cap = target_bytes[fo:fo + sz]
        src = compiled_bytes[src_off:src_off + sz]
        require(len(src) == sz and hashlib.sha256(src).hexdigest() == rec["sha256"],
                f"Source digest mismatch for {rec['id']}")
        res = byte_progress.compare_data(src, cap, rec["relocations"], dyn, va)
        require(res["raw_equal"] and res["relocation_qualified"],
                f"compare_data failed for {rec['id']}")
        intervals.append((va, va + sz))
        tot_bytes += sz
        by_cat[rec["category"]] = by_cat.get(rec["category"], 0) + 1
        kind1_slots += sum(1 for r in rec["relocations"] if r["kind"] == 1)
    intervals.sort()
    for (_, pe), (ns, _) in zip(intervals, intervals[1:]):
        require(pe <= ns, "Overlapping object intervals")
    total_elf_kind1 = sum(1 for v in dyn.values() if v[0] == 1)
    require(kind1_slots == total_elf_kind1 == 924,
            f"Expected all 924 R_X86_64_64 slots, got {kind1_slots}/{total_elf_kind1}")
    return {
        "total_objects": len(doc["records"]),
        "total_bytes": tot_bytes,
        "named_r_x86_64_64_slots": kind1_slots,
        "by_category": by_cat,
    }


def run_controls(target_bytes: bytes, compiled_bytes: bytes, doc: dict) -> list:
    secs = {s["name"]: s for s in sections(target_bytes)}
    dyn = load_dyn(target_bytes)
    rec = doc["records"][0]
    va, sz, src_off, sec_name = rec["address"], rec["size"], rec["source_offset"], rec["section"]
    s = secs[sec_name]
    cap = target_bytes[s["offset"] + va - s["address"]:s["offset"] + va - s["address"] + sz]
    src = compiled_bytes[src_off:src_off + sz]
    rels = rec["relocations"]
    results = []

    def expect_reject(label, fn):
        try:
            fn()
        except ValueError as exc:
            results.append((label, str(exc)))
            return
        raise ValueError(f"Control {label} was unexpectedly accepted")

    # 1. Wrong dynamic symbol name
    bad_sym = [dict(r, symbol="__cxa_pure_virtual") if r["kind"] == 1 else dict(r) for r in rels]
    expect_reject("wrong_symbol", lambda: byte_progress.compare_data(src, cap, bad_sym, dyn, va))
    # 2. Missing dynamic symbol name on kind=1
    no_sym = [{k: v for k, v in r.items() if k != "symbol"} if r["kind"] == 1 else dict(r) for r in rels]
    expect_reject("missing_symbol", lambda: byte_progress.compare_data(src, cap, no_sym, dyn, va))
    # 3. Wrong addend on kind=1
    bad_add = [dict(r, addend=r["addend"] + 8) if r["kind"] == 1 else dict(r) for r in rels]
    expect_reject("wrong_addend", lambda: byte_progress.compare_data(src, cap, bad_add, dyn, va))
    # 4. Non-zero byte in relocated slot
    bad_src = b"\x01" + src[1:]
    expect_reject("nonzero_slot", lambda: byte_progress.compare_data(bad_src, cap, rels, dyn, va))
    # 5. Dropped relocation entry
    expect_reject("dropped_reloc", lambda: byte_progress.compare_data(src, cap, rels[1:], dyn, va))
    return results


def main() -> None:
    target_bytes = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    compiled_bytes = (PKT / "compiled.bin").read_bytes()
    doc = json.loads((PKT / "records.json").read_text())
    summary = verify_all(target_bytes, compiled_bytes, doc)
    controls = run_controls(target_bytes, compiled_bytes, doc)
    print(json.dumps({"summary": summary, "controls_rejected": len(controls)}, indent=2))


if __name__ == "__main__":
    main()
