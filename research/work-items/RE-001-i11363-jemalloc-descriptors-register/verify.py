#!/usr/bin/env python3
"""Offline verifier and controls for RE-001-i11363-jemalloc-descriptors-register (#11363)."""
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
import byte_progress  # noqa: E402

EXPECTED_TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET = Path(__file__).resolve().parent


def require(ok: bool, msg: str) -> None:
    if type(ok) is not bool:
        raise ValueError("require condition must be exact bool")
    if not ok:
        raise ValueError(msg)


def verify_all(target_bytes: bytes, compiled_bytes: bytes, doc: dict) -> dict:
    require(hashlib.sha256(target_bytes).hexdigest() == doc["target_sha256"] == EXPECTED_TARGET_SHA,
            "Target SHA-256 mismatch")
    require(hashlib.sha256(compiled_bytes).hexdigest() == doc["compiled_bin_sha256"],
            "compiled.bin SHA-256 mismatch")

    sec_map = {s["name"]: s for s in sections(target_bytes)}
    relro = sec_map[".data.rel.ro"]
    rela = sec_map[".rela.dyn"]
    dyn = {}
    for off in range(rela["offset"], rela["offset"] + rela["size"], 24):
        slot = int.from_bytes(target_bytes[off:off + 8], "little")
        info = int.from_bytes(target_bytes[off + 8:off + 16], "little")
        addend = int.from_bytes(target_bytes[off + 16:off + 24], "little", signed=True)
        dyn[slot] = (info & 0xffffffff, addend)

    intervals = []
    tot_bytes = 0
    tot_relocs = 0
    for rec in doc["records"]:
        va, sz, src_off = rec["address"], rec["size"], rec["source_offset"]
        fo = relro["offset"] + (va - relro["address"])
        cap = target_bytes[fo:fo + sz]
        src = compiled_bytes[src_off:src_off + sz]
        require(len(src) == sz and hashlib.sha256(src).hexdigest() == rec["sha256"],
                "descriptor source digest mismatch")
        res = byte_progress.compare_data(src, cap, rec["relocations"], dyn, va)
        require(res["raw_equal"] and res["relocation_qualified"], "descriptor compare_data failed")
        intervals.append((va, va + sz))
        tot_bytes += sz
        tot_relocs += len(rec["relocations"])

    intervals.sort()
    for (_, pe), (ns, _) in zip(intervals, intervals[1:]):
        require(pe <= ns, "Overlapping jemalloc descriptor intervals")
    return {"objects": len(doc["records"]), "bytes": tot_bytes, "relocations": tot_relocs}


def run_controls(target_bytes: bytes, compiled_bytes: bytes, doc: dict) -> list[str]:
    out = []
    # Control 1: flip non-relocation byte in first descriptor
    bad_comp = bytearray(compiled_bytes)
    bad_comp[0] ^= 0x01
    bad_doc = json.loads(json.dumps(doc))
    bad_doc["compiled_bin_sha256"] = hashlib.sha256(bytes(bad_comp)).hexdigest()
    bad_doc["records"][0]["sha256"] = hashlib.sha256(bytes(bad_comp[:bad_doc["records"][0]["size"]])).hexdigest()
    try:
        verify_all(target_bytes, bytes(bad_comp), bad_doc)
        raise AssertionError("Control 1 not rejected")
    except ValueError as e:
        out.append(f"control-1 flipped descriptor byte: rejected ({e})")

    # Control 2: drop one R_X86_64_RELATIVE relocation
    bad_doc = json.loads(json.dumps(doc))
    bad_doc["records"][0]["relocations"].pop()
    try:
        verify_all(target_bytes, compiled_bytes, bad_doc)
        raise AssertionError("Control 2 not rejected")
    except ValueError as e:
        out.append(f"control-2 dropped relocation: rejected ({e})")

    # Control 3: corrupt one relocation addend
    bad_doc = json.loads(json.dumps(doc))
    bad_doc["records"][0]["relocations"][0]["addend"] += 8
    try:
        verify_all(target_bytes, compiled_bytes, bad_doc)
        raise AssertionError("Control 3 not rejected")
    except ValueError as e:
        out.append(f"control-3 wrong addend: rejected ({e})")
    return out


EXPECTED_OFFLINE_LOG_EXACT = ['# Command: python3 research/work-items/RE-001-i11363-jemalloc-descriptors-register/verify.py', 'VERIFIED jemalloc descriptors: 81 objects, 18,736 B raw-equal, 939 R_X86_64_RELATIVE relocations', '  control-1 flipped descriptor byte: rejected (descriptor compare_data failed)', '  control-2 dropped relocation: rejected (Data window must record every dynamic relocation in its extent)', '  control-3 wrong addend: rejected (Data relocation differs from the authenticated .rela.dyn entry)', '# Toolchains:', 'gcc (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0', 'Python 3.12.3']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main() -> int:
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    target_bytes = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    compiled_bytes = (PACKET / "compiled.bin").read_bytes()
    doc = json.loads((PACKET / "records.json").read_text())
    s = verify_all(target_bytes, compiled_bytes, doc)
    controls = run_controls(target_bytes, compiled_bytes, doc)
    objs, bts, rels = s["objects"], s["bytes"], s["relocations"]
    print(f"VERIFIED jemalloc descriptors: {objs} objects, {bts:,} B raw-equal, {rels} R_X86_64_RELATIVE relocations")
    for c in controls:
        print(" ", c)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
