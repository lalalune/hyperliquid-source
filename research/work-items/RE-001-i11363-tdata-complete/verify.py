#!/usr/bin/env python3
"""Offline verifier and negative controls for RE-001-i11363-tdata-complete (#11363).

Reads artifacts/node/115/hl-node strictly as static data; never executes it.
"""
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402

EXPECTED_TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET = Path(__file__).resolve().parent


def require(ok: bool, msg: str) -> None:
    if type(ok) is not bool:
        raise ValueError("require condition must be exact bool")
    if not ok:
        raise ValueError(msg)


def verify_records(target_bytes: bytes, compiled_bytes: bytes, doc: dict) -> dict:
    require(hashlib.sha256(target_bytes).hexdigest() == doc["target_sha256"] == EXPECTED_TARGET_SHA,
            "Target SHA-256 mismatch")
    require(hashlib.sha256(compiled_bytes).hexdigest() == doc["compiled_bin_sha256"],
            "compiled.bin SHA-256 mismatch")

    sec_map = {s["name"]: s for s in sections(target_bytes)}
    tdata_sec = sec_map[".tdata"]
    tbss_sec = sec_map[".tbss"]
    text_sec = sec_map[".text"]

    td_va, td_off, td_sz = tdata_sec["address"], tdata_sec["offset"], tdata_sec["size"]
    tb_va, tb_sz = tbss_sec["address"], tbss_sec["size"]
    t_va, t_off = text_sec["address"], text_sec["offset"]
    tcb = doc["pt_tls"]["tcb_offset_base"]
    require(td_sz == 2848 and tb_sz == 1632 and td_sz + tb_sz == tcb == 4480,
            "Unexpected PT_TLS / .tdata / .tbss dimensions")

    n_tdata = target_bytes[td_off:td_off + td_sz]
    covered = set()
    total_symbol_bytes = 0

    for rec in doc["records"]:
        off = rec["tdata_offset"]
        sz = rec["size"]
        src_off = rec["source_offset"]
        va = rec["address"]
        tpoff = rec["tpoff"]

        require(va == td_va + off, f"VA mismatch for {rec['id']}")
        require(tpoff == off - tcb, f"tpoff mismatch for {rec['id']}")
        require(0 <= off and off + sz <= td_sz, f"Out-of-bounds .tdata slice for {rec['id']}")

        target_slice = n_tdata[off:off + sz]
        source_slice = compiled_bytes[src_off:src_off + sz]
        require(len(source_slice) == sz, f"Short compiled slice for {rec['id']}")
        require(source_slice == target_slice, f"Byte mismatch in .tdata for {rec['id']}")
        require(hashlib.sha256(source_slice).hexdigest() == rec["sha256"],
                f"Digest mismatch for {rec['id']}")

        w_va = int(rec["witness_disp_va"], 16)
        w_foff = t_off + (w_va - t_va)
        got_disp = struct.unpack_from("<i", target_bytes, w_foff)[0]
        require(got_disp == tpoff == rec["witness_disp_value"],
                f"TLS operand witness mismatch for {rec['id']}: got {got_disp}, expected {tpoff}")

        for b in range(off, off + sz):
            require(b not in covered, f"Overlapping .tdata byte at +{b}")
            covered.add(b)
        total_symbol_bytes += sz

    gap_bytes = 0
    for gap in doc["alignment_gaps"]:
        goff, gsz = gap["tdata_offset"], gap["size"]
        require(n_tdata[goff:goff + gsz] == bytes(gsz), f"Non-zero alignment gap at +{goff}")
        for b in range(goff, goff + gsz):
            require(b not in covered, f"Gap overlaps symbol at +{b}")
            covered.add(b)
        gap_bytes += gsz

    require(len(covered) == td_sz, f"Unaccounted .tdata bytes: {td_sz - len(covered)}")

    # Verify every nonzero qword in .tdata is owned by exactly one symbol
    nz_count = 0
    for q in range(0, td_sz, 8):
        val = struct.unpack_from("<Q", n_tdata, q)[0]
        if val != 0:
            nz_count += 1
            owners = [
                r["id"] for r in doc["records"]
                if any(r["tdata_offset"] <= q + b < r["tdata_offset"] + r["size"] and n_tdata[q + b] != 0
                       for b in range(8))
            ]
            require(len(owners) == 1, f"Nonzero qword at +{q} has ambiguous/missing owner: {owners}")

    require(nz_count == 34 == doc["tdata_section"]["nonzero_qwords_total"],
            f"Expected 34 nonzero qwords, found {nz_count}")

    return {
        "symbols": len(doc["records"]),
        "symbol_bytes": total_symbol_bytes,
        "alignment_padding_bytes": gap_bytes,
        "tdata_total_bytes": td_sz,
        "nonzero_qwords": nz_count,
    }


def run_controls(target_bytes: bytes, compiled_bytes: bytes, doc: dict) -> list[str]:
    results = []

    # Control 1: flip 1 bit in compiled.bin for first-party lock_id object
    bad_comp = bytearray(compiled_bytes)
    bad_comp[16] ^= 0x01
    bad_doc = json.loads(json.dumps(doc))
    bad_doc["compiled_bin_sha256"] = hashlib.sha256(bytes(bad_comp)).hexdigest()
    try:
        verify_records(target_bytes, bytes(bad_comp), bad_doc)
        raise AssertionError("Control 1 (flipped lock_id byte) was not rejected")
    except ValueError as e:
        results.append(f"control-1 flipped lock_id byte: rejected ({e})")

    # Control 2: shift tokio CONTEXT placement by +8 bytes
    bad_doc = json.loads(json.dumps(doc))
    for r in bad_doc["records"]:
        if r["id"] == "node115-tdata-tokio-context-63f2bf0":
            r["tdata_offset"] += 8
            r["address"] += 8
            r["tpoff"] += 8
    try:
        verify_records(target_bytes, compiled_bytes, bad_doc)
        raise AssertionError("Control 2 (shifted tokio placement) was not rejected")
    except ValueError as e:
        results.append(f"control-2 shifted tokio placement: rejected ({e})")

    # Control 3: corrupt witness displacement VA for rocksdb::perf_level
    bad_doc = json.loads(json.dumps(doc))
    for r in bad_doc["records"]:
        if r["id"] == "node115-tdata-rocksdb-perf-level-63f2c70":
            r["witness_disp_va"] = hex(int(r["witness_disp_va"], 16) + 1)
    try:
        verify_records(target_bytes, compiled_bytes, bad_doc)
        raise AssertionError("Control 3 (corrupted witness VA) was not rejected")
    except ValueError as e:
        results.append(f"control-3 corrupted witness VA: rejected ({e})")

    # Control 4: mutate alignment gap byte in a copy of .tdata
    sec_map = {s["name"]: s for s in sections(target_bytes)}
    td_off = sec_map[".tdata"]["offset"]
    bad_target = bytearray(target_bytes)
    bad_target[td_off + 42] = 0xFF
    bad_doc = json.loads(json.dumps(doc))
    try:
        verify_records(bytes(bad_target), compiled_bytes, bad_doc)
        raise AssertionError("Control 4 (mutated target byte) was not rejected")
    except ValueError as e:
        results.append(f"control-4 mutated target byte: rejected ({e})")

    return results


EXPECTED_LOCK_TLS_RS_EXACT = ['use std::cell::RefCell;', '', 'thread_local! {', '    static LOCK_STACK: RefCell<Vec<[u64; 7]>> = const { RefCell::new(Vec::new()) };', '}', '', '#[unsafe(no_mangle)]', 'pub extern "C" fn touch_lock_stack() -> usize {', '    LOCK_STACK.with(|v| v.borrow().len())', '}']

def lock_tls_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_LOCK_TLS_RS_EXACT else 'lock_tls.rs'

EXPECTED_OFFLINE_LOG_EXACT = ['# Command: python3 research/work-items/RE-001-i11363-tdata-complete/verify.py', 'VERIFIED .tdata: 7 symbols, 2834 symbol B + 14 align-pad B = 2848 B (100.00% of .tdata), 34/34 nonzero qwords', '  control-1 flipped lock_id byte: rejected (Byte mismatch in .tdata for node115-tdata-lock-id-63f2ba0)', '  control-2 shifted tokio placement: rejected (Byte mismatch in .tdata for node115-tdata-tokio-context-63f2bf0)', '  control-3 corrupted witness VA: rejected (TLS operand witness mismatch for node115-tdata-rocksdb-perf-level-63f2c70: got -2130706449, expected -4272)', '  control-4 mutated target byte: rejected (Target SHA-256 mismatch)', '# Two-build determinism: cmp /tmp/lock_tls_a.o /tmp/lock_tls_b.o -> exit 0 (byte-identical)', '# Toolchains:', 'rustc 1.95.0 (59807616e 2026-04-14)', 'gcc (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0', 'Python 3.12.3']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main() -> int:
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if lock_tls_rs_exact_mismatch(open(_exact_dir / 'lock_tls.rs').read().splitlines()):
        raise AssertionError('lock_tls.rs exact mismatch')
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    target_bytes = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    compiled_bytes = (PACKET / "compiled.bin").read_bytes()
    doc = json.loads((PACKET / "records.json").read_text())
    summary = verify_records(target_bytes, compiled_bytes, doc)
    controls = run_controls(target_bytes, compiled_bytes, doc)
    print(f"VERIFIED .tdata: {summary['symbols']} symbols, {summary['symbol_bytes']} symbol B + "
          f"{summary['alignment_padding_bytes']} align-pad B = {summary['tdata_total_bytes']} B "
          f"(100.00% of .tdata), {summary['nonzero_qwords']}/34 nonzero qwords")
    for c in controls:
        print(" ", c)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
