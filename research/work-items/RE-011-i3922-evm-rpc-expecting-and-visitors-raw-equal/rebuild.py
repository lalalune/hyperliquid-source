#!/usr/bin/env python3
"""Independent relocation placement for 9 node #115 first-party evm-rpc FDEs (793 B -> 100% raw-equal).

Zero native-displacement reading for target prediction:
- 7 `visitor_expecting` windows (175 B, 7 PC32 relocations):
  - `node115-fp-w3-exp-042-struct-evmrpcconfig-17577c0`: unique 1-hit `.rodata` singleton
    `b"struct EvmRpcConfig"`.
  - `node115-fp-w3-exp-175-struct-variant-jsonrpcresult-error-174c6f0`,
    `node115-fp-w3-exp-068-struct-jsonrpcerror-174c710`,
    `node115-fp-w3-exp-176-struct-variant-jsonrpcresult-success-174c750`,
    `node115-fp-w3-exp-069-struct-jsonrpcresponse-174c770`,
    `node115-fp-w3-exp-092-struct-paramsobject-174c790`: exact 1-hit contiguous 5-label
    `.rodata` block (`struct JsonRpcError` + `struct variant JsonRpcResult::Error` +
    `struct variant JsonRpcResult::Success` + `struct JsonRpcResponse` + `struct ParamsObject`).
  - `node115-fp-w3-exp-092-struct-paramsobject-29b02f0`: exact 2-hit `.rodata` scan for
    `b"struct ParamsObject"` excluding `" with "` element-count strings (hit[1] for CGU 1).
- `node115-fp-w4-2745310` (`AccountOverride::FieldVisitor::visit_str`, 354 B, 6 relocations):
  - Blind 20-cell `.rodata` instruction-boundary jump-table scan (switch bound `0x13 + 1 = 20`
    decoded directly from compiler `cmp rcx, 0x13`).
  - 3 unique 16-byte-aligned `.rodata.cst16` (`[0x44f000, 0x458000)`) SIMD string singletons:
    `b"compileToAddress"`, `b"MovePrecompileTo"`, `b"movePrecompileTo"`.
  - `.data.rel.ro` `AccountOverride` `FIELDS` slice table (`balance`, `nonce`, `code`, `state`,
    `stateDiff`, `MovePrecompileToAddress`, `movePrecompileToAddress`) uniquely scanned via
    `.rela.dyn` `R_X86_64_RELATIVE` addends in CGU 0 `[0x6420000, 0x6460000)`.
  - `.text` CGU-0 `serde_json::Error::unknown_field` callee independently recovered from non-`evm-rpc`
    witness `node115-fp-w3-field-send-asset-cross-chain-json-23c9bd0`.
- `node115-fp-w4-29aee50` (`EthCallOverrides::FieldVisitor::visit_str`, 264 B, 1 relocation):
  - Blind 9-cell `.rodata` instruction-boundary jump-table scan (switch bound `8 + 1 = 9`
    decoded directly from compiler `cmp rdx, 8`).

Cross-host deterministic (no runtime Python/library version strings in comparison.json)
and `-O`-safe (all invariants raise RuntimeError rather than using assert).
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
PACKET_REL = "research/work-items/RE-011-i3922-evm-rpc-expecting-and-visitors-raw-equal"
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import capstone
from byte_progress import compare, load_registry
from elf_index import sections

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

TARGET_WINDOW_IDS = [
    "node115-fp-w3-exp-042-struct-evmrpcconfig-17577c0",
    "node115-fp-w3-exp-175-struct-variant-jsonrpcresult-error-174c6f0",
    "node115-fp-w3-exp-068-struct-jsonrpcerror-174c710",
    "node115-fp-w3-exp-176-struct-variant-jsonrpcresult-success-174c750",
    "node115-fp-w3-exp-069-struct-jsonrpcresponse-174c770",
    "node115-fp-w3-exp-092-struct-paramsobject-174c790",
    "node115-fp-w3-exp-092-struct-paramsobject-29b02f0",
    "node115-fp-w4-2745310",
    "node115-fp-w4-29aee50",
]

JSON_UNKNOWN_FIELD_WITNESS = "node115-fp-w3-field-send-asset-cross-chain-json-23c9bd0"

EVM_RPC_5BLOCK_PARTS = [
    ("node115-fp-w3-exp-068-struct-jsonrpcerror-174c710", b"struct JsonRpcError"),
    ("node115-fp-w3-exp-175-struct-variant-jsonrpcresult-error-174c6f0", b"struct variant JsonRpcResult::Error"),
    ("node115-fp-w3-exp-176-struct-variant-jsonrpcresult-success-174c750", b"struct variant JsonRpcResult::Success"),
    ("node115-fp-w3-exp-069-struct-jsonrpcresponse-174c770", b"struct JsonRpcResponse"),
    ("node115-fp-w3-exp-092-struct-paramsobject-174c790", b"struct ParamsObject"),
]

ACCOUNT_OVERRIDE_FIELDS = (
    "balance",
    "nonce",
    "code",
    "state",
    "stateDiff",
    "MovePrecompileToAddress",
    "movePrecompileToAddress",
)

ACCOUNT_OVERRIDE_CST16 = [
    (191, b"compileToAddress"),
    (199, b"MovePrecompileTo"),
    (266, b"movePrecompileTo"),
]


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def unwrap_original(w: dict, ev_cache: dict) -> dict:
    """Return the pre-promotion window entry (unwrapping any inline or indirect prior_candidate chain)."""
    cur = w
    while isinstance(cur.get("prior_candidate"), dict):
        pc = cur["prior_candidate"]
        if set(pc.keys()) == {"path", "pointer"}:
            path = pc["path"]
            if path not in ev_cache:
                ev_cache[path] = json.loads((ROOT / path).read_text(encoding="utf-8"))
            val = ev_cache[path]
            for k in pc["pointer"]:
                val = val[k]
            pc = val
        merged = {k: v for k, v in cur.items() if k != "prior_candidate"}
        merged.update(pc)
        cur = merged
    return cur


def resolve_rels(w: dict, ev_cache: dict, prefer_unlinked: bool = False) -> list:
    base = unwrap_original(w, ev_cache) if prefer_unlinked else w
    rref = base.get("relocations")
    if rref is None and isinstance(base.get("prior_candidate"), dict):
        rref = unwrap_original(base, ev_cache).get("relocations")
    if rref is None:
        return []
    if isinstance(rref, list):
        return rref
    path = rref["path"]
    if path not in ev_cache:
        ev_cache[path] = json.loads((ROOT / path).read_text(encoding="utf-8"))
    cur = ev_cache[path]
    for k in rref["pointer"]:
        cur = cur[k]
    return cur


def parse_rela_dyn_relative(data: bytes, secs: dict) -> dict[int, int]:
    trd = secs[".rela.dyn"]
    rel_map: dict[int, int] = {}
    for off in range(trd["offset"], trd["offset"] + trd["size"], 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, off)
        if (r_info & 0xFFFFFFFF) == 8:
            rel_map[r_offset] = r_addend
    return rel_map


def find_all_bytes(haystack: bytes, base_va: int, needle: bytes) -> list[int]:
    hits: list[int] = []
    pos = 0
    while True:
        idx = haystack.find(needle, pos)
        if idx == -1:
            break
        hits.append(base_va + idx)
        pos = idx + 1
    return hits


def find_unique_cst16(ro_bytes: bytes, ro_va: int, chunk16: bytes) -> int:
    hits: list[int] = []
    pos = 0
    while True:
        idx = ro_bytes.find(chunk16, pos)
        if idx == -1:
            break
        va = ro_va + idx
        if va % 16 == 0 and 0x44F000 <= va < 0x458000:
            hits.append(va)
        pos = idx + 1
    check(len(hits) == 1, f"Expected 1 .rodata.cst16 hit for {chunk16!r}, got {[hex(x) for x in hits]}")
    return hits[0]


def extract_switch_ncells(md: capstone.Cs, body: bytes) -> int:
    for ins in list(md.disasm(body, 0))[:10]:
        if ins.mnemonic == "cmp" and "," in ins.op_str:
            rhs = ins.op_str.split(",", 1)[1].strip()
            try:
                return int(rhs, 0) + 1
            except ValueError:
                pass
    raise RuntimeError("Could not extract switch bound from compiler prologue")


def find_unique_jt(ro_bytes: bytes, ro_va: int, start_va: int, valid_offs: set[int], ncells: int) -> int:
    hits: list[int] = []
    n = len(ro_bytes)
    for off in range(0, n - 4 * ncells + 1, 4):
        va = ro_va + off
        ok = True
        for k in range(ncells):
            ck = struct.unpack_from("<i", ro_bytes, off + 4 * k)[0]
            if (va + ck) - start_va not in valid_offs:
                ok = False
                break
        if ok:
            hits.append(va)
    check(len(hits) == 1, f"Expected 1 {ncells}-cell jump table for {hex(start_va)}, got {[hex(x) for x in hits]}")
    return hits[0]


def find_unique_slice_table(
    data: bytes, tro: dict, tdr: dict, rel_map: dict[int, int], lo: int, hi: int, expected: tuple[str, ...]
) -> int:
    hits: list[int] = []
    for va in range(lo, hi, 8):
        ok = True
        for k, s_exp in enumerate(expected):
            p = rel_map.get(va + 16 * k)
            if p is None or not (tro["address"] <= p < tro["address"] + tro["size"]):
                ok = False
                break
            length = struct.unpack_from("<Q", data, tdr["offset"] + (va + 16 * k + 8) - tdr["address"])[0]
            if length != len(s_exp):
                ok = False
                break
            ro_off = tro["offset"] + (p - tro["address"])
            if data[ro_off : ro_off + length] != s_exp.encode("ascii"):
                ok = False
                break
        if ok:
            hits.append(va)
    check(len(hits) == 1, f"Expected 1 .data.rel.ro slice table for {expected}, got {[hex(x) for x in hits]}")
    return hits[0]


def recover_json_unknown_field_witness(data: bytes, ttext: dict, w: dict, ev_cache: dict) -> int:
    check(w["component"] != "evm-rpc", f"Witness {w['id']} must not belong to evm-rpc")
    s = w["start"]
    plt32 = [r for r in resolve_rels(w, ev_cache, prefer_unlinked=True) if r.get("kind", r.get("type")) == 4]
    check(len(plt32) >= 1, f"Expected PLT32 call in witness {w['id']}")
    r = plt32[0]
    off = r["offset"]
    add = r.get("addend", -4)
    disp = struct.unpack_from("<i", data, ttext["offset"] + (s - ttext["address"]) + off)[0]
    return s + off + disp - add


def build_or_check(check_only: bool, registry_path: str | None = None) -> None:
    target_path = ROOT / TARGET_REL
    data = target_path.read_bytes()
    actual_sha = sha256_bytes(data)
    check(actual_sha == TARGET_SHA, f"Target SHA-256 mismatch: {actual_sha} != {TARGET_SHA}")

    secs = {s["name"]: s for s in sections(data)}
    ttext = secs[".text"]
    tro = secs[".rodata"]
    tdr = secs[".data.rel.ro"]
    ro_bytes = data[tro["offset"] : tro["offset"] + tro["size"]]
    ro_va = tro["address"]
    rel_map = parse_rela_dyn_relative(data, secs)

    if registry_path is not None:
        bw = json.loads(Path(registry_path).read_text(encoding="utf-8"))
    else:
        bw = load_registry(ROOT)
    by_id = {w["id"]: w for w in bw["windows"]}
    ev_cache: dict = {}

    # 1. Independently resolve .rodata singletons / contiguous block for the 7 expecting windows.
    cfg_hits = find_all_bytes(ro_bytes, ro_va, b"struct EvmRpcConfig")
    check(len(cfg_hits) == 1, f"Expected 1 hit for 'struct EvmRpcConfig', got {[hex(x) for x in cfg_hits]}")

    block_bytes = b"".join(part for _, part in EVM_RPC_5BLOCK_PARTS)
    block_hits = find_all_bytes(ro_bytes, ro_va, block_bytes)
    check(len(block_hits) == 1, f"Expected 1 hit for contiguous 5-label evm-rpc block, got {[hex(x) for x in block_hits]}")

    expecting_va: dict[str, tuple[int, str]] = {
        "node115-fp-w3-exp-042-struct-evmrpcconfig-17577c0": (
            cfg_hits[0],
            "unique_rodata_singleton:struct EvmRpcConfig",
        )
    }
    cursor = block_hits[0]
    for wid, part in EVM_RPC_5BLOCK_PARTS:
        expecting_va[wid] = (cursor, f"unique_rodata_5block:{part.decode('ascii')}")
        cursor += len(part)

    # Second CGU copy of `struct ParamsObject` (excluding `" with "` element-count strings).
    po_hits = [
        va
        for va in find_all_bytes(ro_bytes, ro_va, b"struct ParamsObject")
        if ro_bytes[(va - ro_va) + 19 : (va - ro_va) + 25] != b" with "
    ]
    check(len(po_hits) == 2, f"Expected exactly 2 non-'with' hits for 'struct ParamsObject', got {[hex(x) for x in po_hits]}")
    check(po_hits[0] == expecting_va["node115-fp-w3-exp-092-struct-paramsobject-174c790"][0], "CGU 0 ParamsObject mismatch")
    expecting_va["node115-fp-w3-exp-092-struct-paramsobject-29b02f0"] = (
        po_hits[1],
        "cgu1_rodata_no_with:struct ParamsObject",
    )

    # 2. Independently resolve AccountOverride FIELDS slice table, 3 cst16 SIMD chunks, and unknown_field witness.
    ao_fields_va = find_unique_slice_table(
        data, tro, tdr, rel_map, 0x6420000, 0x6460000, ACCOUNT_OVERRIDE_FIELDS
    )
    ao_cst16 = {off: (find_unique_cst16(ro_bytes, ro_va, ch), ch) for off, ch in ACCOUNT_OVERRIDE_CST16}
    json_unk_field_va = recover_json_unknown_field_witness(data, ttext, by_id[JSON_UNKNOWN_FIELD_WITNESS], ev_cache)

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    records = []
    previous_entries = []
    placed_buf = bytearray()
    total_shift8 = 0
    total_jt_shift4 = 0

    any_promoted = False
    for wid in TARGET_WINDOW_IDS:
        raw_entry = by_id[wid]
        if isinstance(raw_entry.get("prior_candidate"), dict):
            any_promoted = True
        base = unwrap_original(raw_entry, ev_cache)
        s, e = base["start"], base["end"]
        sz = e - s
        tbody = data[ttext["offset"] + (s - ttext["address"]) : ttext["offset"] + (e - ttext["address"])]
        check(sha256_bytes(tbody) == base["target_body_sha256"], f"Target body SHA mismatch for {wid}")

        src_all = (ROOT / base["source"]["path"]).read_bytes()
        src_off = base["source"].get("offset", 0)
        unlinked = src_all[src_off : src_off + sz]
        check(sha256_bytes(unlinked) == base["source"]["body_sha256"], f"Unlinked SHA mismatch for {wid}")

        rels = resolve_rels(base, ev_cache)
        fields = []

        if wid in expecting_va:
            check(len(rels) == 1, f"Expected 1 reloc in expecting window {wid}")
            r = rels[0]
            dest, basis = expecting_va[wid]
            fields.append({
                "offset": r["offset"],
                "width": 4,
                "kind": r.get("kind", r.get("type")),
                "addend": r.get("addend", -4),
                "destination": dest,
                "basis": basis,
            })
        elif wid == "node115-fp-w4-2745310":
            valid_offs = {ins.address for ins in md.disasm(unlinked, 0)}
            ncells = extract_switch_ncells(md, unlinked)
            check(ncells == 20, f"Expected 20 switch cells for 2745310, got {ncells}")
            jt_va = find_unique_jt(ro_bytes, ro_va, s, valid_offs, ncells)
            for r in rels:
                off = r["offset"]
                rkind = r.get("kind", r.get("type"))
                addend = r.get("addend", -4)
                if rkind == 2:
                    if off == 20:
                        dest, basis = jt_va, "blind_rodata_jt:account_override_20cell"
                    elif off in ao_cst16:
                        dest, ch = ao_cst16[off]
                        basis = f"unique_cst16:{ch.decode('ascii')}"
                    elif off == 303:
                        dest, basis = ao_fields_va, "cgu0_relro_slice:account_override_fields"
                    else:
                        raise RuntimeError(f"Unmapped PC32 off={off} in {wid}")
                elif rkind == 4:
                    dest, basis = json_unk_field_va, f"witness_text:{JSON_UNKNOWN_FIELD_WITNESS}:json_unknown_field"
                else:
                    raise RuntimeError(f"Unexpected reloc kind {rkind} in {wid}")
                fields.append({
                    "offset": off,
                    "width": 4,
                    "kind": rkind,
                    "addend": addend,
                    "destination": dest,
                    "basis": basis,
                })
        elif wid == "node115-fp-w4-29aee50":
            check(len(rels) == 1, f"Expected 1 reloc in {wid}")
            valid_offs = {ins.address for ins in md.disasm(unlinked, 0)}
            ncells = extract_switch_ncells(md, unlinked)
            check(ncells == 9, f"Expected 9 switch cells for 29aee50, got {ncells}")
            jt_va = find_unique_jt(ro_bytes, ro_va, s, valid_offs, ncells)
            r = rels[0]
            fields.append({
                "offset": r["offset"],
                "width": 4,
                "kind": r.get("kind", r.get("type")),
                "addend": r.get("addend", -4),
                "destination": jt_va,
                "basis": "blind_rodata_jt:eth_call_overrides_9cell",
            })
        else:
            raise RuntimeError(f"Unexpected window id {wid}")

        placed = bytearray(unlinked)
        orig_slots: list[tuple[int, bytes]] = []
        for f in fields:
            off = f["offset"]
            orig_slots.append((off, bytes(placed[off : off + 4])))
            disp = f["destination"] + f["addend"] - (s + off)
            struct.pack_into("<i", placed, off, disp)

        cmp_before = compare(unlinked, tbody, rels)
        cmp_after = compare(bytes(placed), tbody, [])
        check(
            cmp_after["raw_equal"],
            f"Placement failed raw_equal for {wid}: diffs={cmp_after['raw_difference_offsets'][:10]}",
        )

        # Reversibility control.
        reverted = bytearray(placed)
        for off, orig4 in orig_slots:
            reverted[off : off + 4] = orig4
        check(bytes(reverted) == unlinked, f"Reversibility failed for {wid}")

        # Negative controls: +8 shift on every placed field, +4 on every JT, 1-bit flip on byte 0.
        for f in fields:
            off = f["offset"]
            bad8 = bytearray(placed)
            struct.pack_into("<i", bad8, off, (f["destination"] + 8) + f["addend"] - (s + off))
            check(bytes(bad8) != tbody, f"+8 shift control unexpectedly matched for {wid}@{off}")
            total_shift8 += 1
            if f["basis"].startswith("blind_rodata_jt:"):
                bad4 = bytearray(placed)
                struct.pack_into("<i", bad4, off, (f["destination"] + 4) + f["addend"] - (s + off))
                check(bytes(bad4) != tbody, f"+4 JT shift control unexpectedly matched for {wid}@{off}")
                total_jt_shift4 += 1

        flipped = bytearray(placed)
        flipped[0] ^= 0x01
        check(bytes(flipped) != tbody, f"1-bit flip control unexpectedly matched for {wid}")

        poff = len(placed_buf)
        placed_buf.extend(placed)
        psha = sha256_bytes(bytes(placed))

        records.append({
            "id": wid,
            "component": "evm-rpc",
            "start_va": hex(s),
            "end_va": hex(e),
            "start": s,
            "end": e,
            "size": sz,
            "placed_offset": poff,
            "target_body_sha256": base["target_body_sha256"],
            "unlinked_body_sha256": base["source"]["body_sha256"],
            "placed_body_sha256": psha,
            "raw_equal_before": cmp_before["raw_equal_bytes"],
            "raw_equal_after": cmp_after["raw_equal_bytes"],
            "fields": fields,
            "relocations": [],
        })
        previous_entries.append(base)

    summary = {
        "windows": len(records),
        "total_bytes": sum(r["size"] for r in records),
        "raw_equal_windows_before": 0,
        "raw_equal_windows_after": len(records),
        "raw_equal_bytes_before": sum(r["raw_equal_before"] for r in records),
        "raw_equal_bytes_after": sum(r["raw_equal_after"] for r in records),
        "raw_equal_bytes_gain": sum(r["raw_equal_after"] - r["raw_equal_before"] for r in records),
        "relocations_placed": sum(len(r["fields"]) for r in records),
        "relocations_remaining": 0,
        "shift8_controls_failed": total_shift8,
        "jt_shift4_controls_failed": total_jt_shift4,
        "bitflip_controls_failed": len(records),
        "reversibility_verified": len(records),
        "placed_bin_sha256": sha256_bytes(bytes(placed_buf)),
    }

    doc = {
        "schema_version": 1,
        "packet": "RE-011-i3922-evm-rpc-expecting-and-visitors-raw-equal",
        "issue": 3922,
        "component": "evm-rpc",
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA},
        "witnesses": {
            "json_unknown_field": JSON_UNKNOWN_FIELD_WITNESS,
        },
        "summary": summary,
        "records": records,
    }

    comp_text = json.dumps(doc, indent=2) + "\n"
    prev_text = json.dumps(previous_entries, indent=2) + "\n"

    if check_only:
        check((PACKET_DIR / "placed.bin").read_bytes() == bytes(placed_buf), "placed.bin drift")
        check((PACKET_DIR / "comparison.json").read_text(encoding="utf-8") == comp_text, "comparison.json drift")
        if any_promoted:
            stored_prev = json.loads((PACKET_DIR / "previous.json").read_text(encoding="utf-8"))
            check(len(stored_prev) == len(previous_entries), "previous.json length drift")
            for exp, got in zip(stored_prev, previous_entries, strict=True):
                for key in ("id", "component", "target", "start", "end", "target_body_sha256", "source", "relocations"):
                    check(got.get(key) == exp.get(key), f"previous.json {key} drift for {exp['id']}")
        else:
            check((PACKET_DIR / "previous.json").read_text(encoding="utf-8") == prev_text, "previous.json drift")
        print(json.dumps({"status": "CHECK_PASS", "summary": summary}, indent=2))
        return

    PACKET_DIR.mkdir(parents=True, exist_ok=True)
    (PACKET_DIR / "placed.bin").write_bytes(bytes(placed_buf))
    (PACKET_DIR / "comparison.json").write_text(comp_text, encoding="utf-8")
    (PACKET_DIR / "previous.json").write_text(prev_text, encoding="utf-8")
    print(json.dumps({"status": "BUILT", "summary": summary}, indent=2))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--registry", default=None)
    args = ap.parse_args()
    build_or_check(check_only=args.check, registry_path=args.registry)
