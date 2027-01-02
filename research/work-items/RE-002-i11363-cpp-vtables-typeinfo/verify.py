#!/usr/bin/env python3
"""Offline verifier and negative controls for RE-002-i11363-cpp-vtables-typeinfo (#11363).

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
    ro = sec_map[".rodata"]
    rela = sec_map[".rela.dyn"]
    text_sec = sec_map[".text"]
    eh_hdr = sec_map[".eh_frame_hdr"]

    dyn = {}
    for off in range(rela["offset"], rela["offset"] + rela["size"], 24):
        slot = int.from_bytes(target_bytes[off:off + 8], "little")
        info = int.from_bytes(target_bytes[off + 8:off + 16], "little")
        addend = int.from_bytes(target_bytes[off + 16:off + 24], "little", signed=True)
        dyn[slot] = (info & 0xffffffff, addend)

    fde_starts = set()
    eh_off = eh_hdr["offset"]
    eh_va = eh_hdr["address"]
    fde_cnt = struct.unpack_from("<i", target_bytes, eh_off + 8)[0]
    require(fde_cnt >= 0, 'negative eh_frame_hdr entry count')
    for i in range(fde_cnt):
        init_rel = struct.unpack_from("<i", target_bytes, eh_off + 12 + i * 8)[0]
        fde_starts.add(eh_va + init_rel)

    def read_cstr(va: int) -> str:
        require(ro["address"] <= va < ro["address"] + ro["size"], f"_ZTS VA outside .rodata: {hex(va)}")
        fo = ro["offset"] + (va - ro["address"])
        end = target_bytes.find(b"\x00", fo, fo + 1024)
        require(end > fo, f"Unterminated _ZTS string at {hex(va)}")
        return target_bytes[fo:end].decode("ascii")

    # 1. Verify all 720 C++ type_info objects
    zti_by_va = {}
    zti_bytes = 0
    for rec in doc["typeinfos"]:
        va, sz = rec["address"], rec["size"]
        require(relro["address"] <= va and va + sz <= relro["address"] + relro["size"],
                "type_info outside .data.rel.ro")
        fo = relro["offset"] + (va - relro["address"])
        cap = target_bytes[fo:fo + sz]
        require(hashlib.sha256(cap).hexdigest() == rec["sha256"], "type_info body digest mismatch")
        expected_slots = {slot - va for slot in range(va, va + sz, 8) if slot in dyn}
        recorded_slots = {r["offset"] for r in rec["relocations"]}
        require(recorded_slots == expected_slots, "type_info relocation set mismatch")
        for r in rec["relocations"]:
            require(dyn.get(va + r["offset"]) == (r["kind"], r["addend"]), "type_info .rela.dyn mismatch")
        name_va = dyn[va + 8][1]
        cstr = read_cstr(name_va)
        require(cstr == rec["zts_name"] and "_ZTI" + cstr.lstrip("*") == rec["symbol"],
                "type_info _ZTS binding mismatch")
        zti_by_va[va] = rec["symbol"]
        zti_bytes += sz

    # 2. Verify all 361 registered R_X86_64_RELATIVE-only C++ vtables via byte_progress.compare_data
    reg_bytes = 0
    reg_intervals = []
    text_slots_ok = 0
    for rec in doc["records"]:
        va, sz, src_off = rec["address"], rec["size"], rec["source_offset"]
        fo = relro["offset"] + (va - relro["address"])
        cap = target_bytes[fo:fo + sz]
        src = compiled_bytes[src_off:src_off + sz]
        require(len(src) == sz and hashlib.sha256(src).hexdigest() == rec["sha256"],
                "vtable source digest mismatch")
        res = byte_progress.compare_data(src, cap, rec["relocations"], dyn, va)
        require(res["raw_equal"] and res["relocation_qualified"], "vtable compare_data failed")
        rtti_va = dyn[va + 8][1]
        require(rtti_va in zti_by_va and "_ZTV" + zti_by_va[rtti_va][4:] == rec["symbol"],
                "vtable RTTI slot does not bind to matching _ZTI")
        for r in rec["relocations"]:
            if text_sec["address"] <= r["addend"] < text_sec["address"] + text_sec["size"]:
                require(r["addend"] in fde_starts, "vtable function slot not on FDE start")
                text_slots_ok += 1
        reg_intervals.append((va, va + sz))
        reg_bytes += sz

    reg_intervals.sort()
    for (_, prev_e), (next_s, _) in zip(reg_intervals, reg_intervals[1:]):
        require(prev_e <= next_s, "Overlapping registered vtable intervals")

    # 3. Verify all 33 kind=1 (__cxa_pure_virtual) C++ vtables
    unreg_bytes = 0
    for rec in doc["unregistered_kind1_vtables"]:
        va, sz = rec["address"], rec["size"]
        fo = relro["offset"] + (va - relro["address"])
        cap = target_bytes[fo:fo + sz]
        require(hashlib.sha256(cap).hexdigest() == rec["sha256"], "kind1 vtable digest mismatch")
        expected_slots = {slot - va for slot in range(va, va + sz, 8) if slot in dyn}
        recorded_slots = {r["offset"] for r in rec["relocations"]}
        require(recorded_slots == expected_slots, "kind1 vtable relocation set mismatch")
        for r in rec["relocations"]:
            require(dyn.get(va + r["offset"]) == (r["kind"], r["addend"]), "kind1 vtable .rela.dyn mismatch")
            if r["kind"] == 8 and text_sec["address"] <= r["addend"] < text_sec["address"] + text_sec["size"]:
                require(r["addend"] in fde_starts, "kind1 vtable function slot not on FDE start")
                text_slots_ok += 1
        rtti_va = dyn[va + 8][1]
        require(rtti_va in zti_by_va and "_ZTV" + zti_by_va[rtti_va][4:] == rec["symbol"],
                "kind1 vtable RTTI slot mismatch")
        unreg_bytes += sz

    return {
        "vtables_registered": len(doc["records"]),
        "vtables_registered_bytes": reg_bytes,
        "vtables_kind1": len(doc["unregistered_kind1_vtables"]),
        "vtables_kind1_bytes": unreg_bytes,
        "typeinfos": len(doc["typeinfos"]),
        "typeinfos_bytes": zti_bytes,
        "total_bytes": reg_bytes + unreg_bytes + zti_bytes,
        "text_slots_on_fde": text_slots_ok,
    }


def run_controls(target_bytes: bytes, compiled_bytes: bytes, doc: dict) -> list[str]:
    out = []

    # Control 1: flip 1 byte in compiled.bin (offset-to-top non-reloc word of first vtable)
    bad_comp = bytearray(compiled_bytes)
    bad_comp[0] ^= 0x01
    bad_doc = json.loads(json.dumps(doc))
    bad_doc["compiled_bin_sha256"] = hashlib.sha256(bytes(bad_comp)).hexdigest()
    bad_doc["records"][0]["sha256"] = hashlib.sha256(bytes(bad_comp[:bad_doc["records"][0]["size"]])).hexdigest()
    try:
        verify_all(target_bytes, bytes(bad_comp), bad_doc)
        raise AssertionError("Control 1 not rejected")
    except ValueError as e:
        out.append(f"control-1 flipped offset-to-top byte: rejected ({e})")

    # Control 2: drop one R_X86_64_RELATIVE relocation from first vtable
    bad_doc = json.loads(json.dumps(doc))
    bad_doc["records"][0]["relocations"].pop()
    try:
        verify_all(target_bytes, compiled_bytes, bad_doc)
        raise AssertionError("Control 2 not rejected")
    except ValueError as e:
        out.append(f"control-2 dropped vtable relocation: rejected ({e})")

    # Control 3: corrupt one .rela.dyn addend in first vtable
    bad_doc = json.loads(json.dumps(doc))
    bad_doc["records"][0]["relocations"][0]["addend"] += 8
    try:
        verify_all(target_bytes, compiled_bytes, bad_doc)
        raise AssertionError("Control 3 not rejected")
    except ValueError as e:
        out.append(f"control-3 wrong relocation addend: rejected ({e})")

    # Control 4: corrupt a type_info symbol binding
    bad_doc = json.loads(json.dumps(doc))
    bad_doc["typeinfos"][0]["symbol"] += "_bad"
    try:
        verify_all(target_bytes, compiled_bytes, bad_doc)
        raise AssertionError("Control 4 not rejected")
    except ValueError as e:
        out.append(f"control-4 corrupted type_info symbol: rejected ({e})")

    return out


def main() -> int:
    target_bytes = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    compiled_bytes = (PACKET / "compiled.bin").read_bytes()
    doc = json.loads((PACKET / "records.json").read_text())
    s = verify_all(target_bytes, compiled_bytes, doc)
    controls = run_controls(target_bytes, compiled_bytes, doc)
    print(
        f"VERIFIED C++ RTTI+vtables: {s['vtables_registered']} registered vtables ({s['vtables_registered_bytes']:,} B) + "
        f"{s['vtables_kind1']} kind1 vtables ({s['vtables_kind1_bytes']:,} B) + "
        f"{s['typeinfos']} type_info ({s['typeinfos_bytes']:,} B) = {s['total_bytes']:,} B; "
        f"{s['text_slots_on_fde']} virtual method slots all on FDE starts"
    )
    for c in controls:
        print(" ", c)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
