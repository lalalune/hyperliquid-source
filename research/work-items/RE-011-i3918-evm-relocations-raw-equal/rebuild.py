#!/usr/bin/env python3
"""Independently derive and place 150 PC32 relocations across 84 existing
first-party `evm` windows (10,805 B) in Linux x86-64 node #115, upgrading all
84 windows to 100.00% raw-equal (`relocations: null`) with zero native-
displacement peeking.

Target: artifacts/node/115/hl-node
SHA-256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone

def _load_sharded_registry(root_path, reg_path="research/byte-windows.json"):
    import sys as _sys
    from pathlib import Path as _Path
    _root = _Path(root_path).resolve()
    _tools = str(_root / "tools")
    if _tools not in _sys.path:
        _sys.path.insert(0, _tools)
    import byte_progress as _bp
    return _bp.load_registry(_root, reg_path)


PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from elf_index import sections as elf_sections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_BIN = REPO_ROOT / TARGET_REL
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET_REL = "research/work-items/RE-011-i3918-evm-relocations-raw-equal"
REGISTRY_PATH = REPO_ROOT / "research/byte-windows.json"

# Exact 12 SIMD 16-byte chunks compared in HyperEvm::FieldVisitor::visit_str
# (ordered by relocation offset in the 629-byte compiled body; field names
# grounded in RE-011-node115-stream-f-logic-byte-matches/lib.rs).
HYPEREVM_VISIT_STR_CST16 = [
    (136, b"big_block_contex"),
    (144, b"t" + b"\x00" * 15),
    (249, b"ll_block_context"),
    (257, b"small_block_cont"),
    (303, b"bled" + b"\x00" * 12),
    (311, b"l1_transfers_ena"),
    (447, b"tive_token_queue"),
    (455, b"l1_to_evm_native"),
    (488, b"e_writer_actions"),
    (496, b"disabled_core_wr"),
    (538, b"_evm_erc20_queue"),
    (546, b"l1_to_evm_erc20_"),
]

SCALED_PRECOMPILE_SPECS = [
    (0x01, 5),
    (0x05, 10),
    (0x06, 10),
    (0x07, 10),
    (0x08, 10),
    (0x09, 10),
    (0x0A, 40),
]


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_elf() -> tuple[dict, dict, dict, bytes]:
    raw = TARGET_BIN.read_bytes()
    actual = sha256_hex(raw)
    if actual != TARGET_SHA256:
        raise RuntimeError(f"Target SHA-256 mismatch: {actual} != {TARGET_SHA256}")
    by_name = {s["name"]: s for s in elf_sections(raw)}
    return by_name[".text"], by_name[".rodata"], by_name[".data.rel.ro"], raw


def load_relocs_for(win: dict, cache: dict) -> list[dict]:
    ref = win.get("relocations")
    if not ref:
        return []
    path = ref["path"]
    if path not in cache:
        cache[path] = json.loads((REPO_ROOT / path).read_text(encoding="utf-8"))
    val = cache[path]
    for key in ref["pointer"]:
        val = val[key]
    return [val] if isinstance(val, dict) else list(val)


def load_source_bytes(win: dict, bin_cache: dict) -> bytes:
    src = win["source"]
    path = src["path"]
    if path not in bin_cache:
        data = (REPO_ROOT / path).read_bytes()
        if src.get("encoding") == "hex":
            data = bytes.fromhex(data.decode("ascii"))
        bin_cache[path] = data
    off = src.get("offset", 0)
    length = src.get("length", win["end"] - win["start"])
    out = bin_cache[path][off : off + length]
    if sha256_hex(out) != src["body_sha256"]:
        raise RuntimeError(f"Source digest mismatch for {win['id']}")
    return out


def find_unique_rodata_label(ro_bytes: bytes, ro_va: int, label_bytes: bytes) -> int | None:
    hits = []
    pos = 0
    slen = len(label_bytes)
    while True:
        idx = ro_bytes.find(label_bytes, pos)
        if idx == -1:
            break
        if ro_bytes[idx + slen : idx + slen + 6] != b" with ":
            hits.append(ro_va + idx)
        pos = idx + 1
    return hits[0] if len(hits) == 1 else None


def find_unique_cst16(ro_bytes: bytes, ro_va: int, chunk: bytes) -> int:
    assert len(chunk) == 16
    limit = 0x458000 - ro_va
    hits = []
    for off in range(0, limit, 16):
        if ro_bytes[off : off + 16] == chunk:
            hits.append(ro_va + off)
    if len(hits) != 1:
        raise RuntimeError(f"Expected 1 cst16 hit for {chunk!r}, found {len(hits)}")
    return hits[0]


def find_unique_pic_jump_table(
    ro_bytes: bytes,
    ro_va: int,
    start: int,
    end: int,
    src_bytes: bytes,
    n_cells: int,
    min_distinct: int = 10,
) -> int:
    """Blind scan of 4-byte-aligned .rodata for an n_cells PC-relative int32
    jump table whose every destination `jt_va + cell` lands on an exact
    instruction boundary inside [start + 27, end) of the unlinked compiler body."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    insn_offsets = {insn.address for insn in md.disasm(src_bytes, 0) if insn.address >= 27}
    n_words = len(ro_bytes) // 4
    words = struct.unpack_from(f"<{n_words}i", ro_bytes, 0)
    lo_base = start + 27
    hits = []
    for i in range(0, n_words - n_cells + 1):
        jt_va = ro_va + i * 4
        lo = lo_base - jt_va
        hi = end - jt_va
        c0 = words[i]
        if not (lo <= c0 < hi) or (jt_va + c0 - start) not in insn_offsets:
            continue
        ok = True
        distinct = {c0}
        for j in range(1, n_cells):
            cj = words[i + j]
            if not (lo <= cj < hi) or (jt_va + cj - start) not in insn_offsets:
                ok = False
                break
            distinct.add(cj)
        if ok and len(distinct) >= min_distinct:
            hits.append(jt_va)
    if len(hits) != 1:
        raise RuntimeError(
            f"Expected 1 unique {n_cells}-cell jump table for 0x{start:x}..0x{end:x}, found {len(hits)}: {[hex(h) for h in hits]}"
        )
    return hits[0]


def find_unique_scaled_table(rr_bytes: bytes, rr_va: int) -> int:
    pattern = b""
    for last_byte, div in SCALED_PRECOMPILE_SPECS:
        pattern += b"\x00" * 19 + bytes([last_byte]) + b"\x00" * 12 + struct.pack("<Q", div)
    hits = []
    pos = 0
    while True:
        idx = rr_bytes.find(pattern, pos)
        if idx == -1:
            break
        hits.append(rr_va + idx)
        pos = idx + 1
    if len(hits) != 1:
        raise RuntimeError(f"Expected 1 scaled precompile table in .data.rel.ro, found {len(hits)}")
    return hits[0]


def place_and_verify(prior_windows: list[dict]) -> tuple[bytes, dict, dict]:
    text_sec, ro_sec, rr_sec, raw_elf = load_elf()
    ro_va = ro_sec["address"]
    ro_bytes = raw_elf[ro_sec["offset"] : ro_sec["offset"] + ro_sec["size"]]
    rr_va = rr_sec["address"]
    rr_bytes = raw_elf[rr_sec["offset"] : rr_sec["offset"] + rr_sec["size"]]
    text_va = text_sec["address"]
    text_off = text_sec["offset"]

    # Independently precompute the 12 unique cst16 chunks and the scaled table base.
    cst16_vas = {off: (chunk, find_unique_cst16(ro_bytes, ro_va, chunk)) for off, chunk in HYPEREVM_VISIT_STR_CST16}
    scaled_table_va = find_unique_scaled_table(rr_bytes, rr_va)

    rel_cache: dict = {}
    bin_cache: dict = {}

    placed_buf = bytearray()
    records = []
    upgraded_windows = []
    skipped_multi = []

    total_shift_controls = 0
    total_jt_shift_controls = 0
    total_bitflip_controls = 0
    total_reversals = 0
    raw_equal_before_total = 0

    for orig_win in prior_windows:
        # Unwrap if already upgraded previously
        base_win = orig_win.get("prior_candidate", orig_win)
        start, end = base_win["start"], base_win["end"]
        length = end - start
        src_bytes = load_source_bytes(base_win, bin_cache)
        rels = load_relocs_for(base_win, rel_cache)
        tgt_bytes = raw_elf[text_off + (start - text_va) : text_off + (end - text_va)]
        if sha256_hex(tgt_bytes) != base_win["target_body_sha256"]:
            raise RuntimeError(f"Target digest mismatch for {base_win['id']}")

        category = None
        placements: list[dict] = []

        # Category 1: 25-byte single-reloc Visitor::expecting windows
        if len(rels) == 1 and length == 25:
            lbl = base_win["label"]
            if "(" in lbl and ")" in lbl:
                inner = lbl[lbl.find("(") + 1 : lbl.find(")")]
                idx_ba = src_bytes.find(b"\xba")
                slen = struct.unpack_from("<I", src_bytes, idx_ba + 1)[0]
                if len(inner.encode("ascii")) == slen:
                    va = find_unique_rodata_label(ro_bytes, ro_va, inner.encode("ascii"))
                    if va is None:
                        skipped_multi.append({"id": base_win["id"], "label": inner, "reason": "multi-hit in .rodata"})
                        continue
                    category = "visitor_expecting"
                    r = rels[0]
                    placements.append(
                        {
                            "offset": r["offset"],
                            "kind": r.get("kind", r.get("type")),
                            "addend": r["addend"],
                            "dest_va": va,
                            "dest_hex": f"0x{va:x}",
                            "basis": f"unique .rodata singleton {inner!r}",
                            "is_jump_table": False,
                        }
                    )

        # Category 2: wave4 HyperEvm::FieldVisitor (visit_bytes x3, visit_str x5)
        elif "wave4-consolidation" in base_win["evidence"] and "HyperEvm::FieldVisitor" in base_win["label"]:
            category = "hyperevm_field_visitor"
            # Verify switch bound `cmp rdx, 0x1a` -> 27 cells
            if src_bytes[7:11] != b"\x48\x83\xfa\x1a":
                raise RuntimeError(f"Unexpected switch bound in {base_win['id']}")
            jt_va = find_unique_pic_jump_table(ro_bytes, ro_va, start, end, src_bytes, n_cells=27, min_distinct=10)
            for r in rels:
                ro = r["offset"]
                if ro == 20:
                    placements.append(
                        {
                            "offset": ro,
                            "kind": r.get("kind", r.get("type")),
                            "addend": r["addend"],
                            "dest_va": jt_va,
                            "dest_hex": f"0x{jt_va:x}",
                            "basis": "unique 27-cell .rodata PIC jump table inside caller FDE",
                            "is_jump_table": True,
                        }
                    )
                elif ro in cst16_vas:
                    chunk, cva = cst16_vas[ro]
                    placements.append(
                        {
                            "offset": ro,
                            "kind": r.get("kind", r.get("type")),
                            "addend": r["addend"],
                            "dest_va": cva,
                            "dest_hex": f"0x{cva:x}",
                            "basis": f"unique 16B-aligned .rodata.cst16 chunk {chunk!r}",
                            "is_jump_table": False,
                        }
                    )
                else:
                    raise RuntimeError(f"Unexpected reloc offset {ro} in {base_win['id']}")

        # Category 3: scaled_precompile_selector (0x46a0eb0)
        elif base_win["id"] == "node115-evm-scaled-precompile-selector-46a0eb0":
            category = "scaled_precompile_selector"
            sorted_rels = sorted(rels, key=lambda x: x["offset"])
            if len(sorted_rels) != 7:
                raise RuntimeError(f"Expected 7 relocs in {base_win['id']}")
            for idx_e, r in enumerate(sorted_rels):
                va = scaled_table_va + idx_e * 0x28
                b_last, div = SCALED_PRECOMPILE_SPECS[idx_e]
                placements.append(
                    {
                        "offset": r["offset"],
                        "kind": r.get("kind", r.get("type")),
                        "addend": r["addend"],
                        "dest_va": va,
                        "dest_hex": f"0x{va:x}",
                        "basis": f"unique .data.rel.ro 7x40B scaled precompile table entry[{idx_e}] (0x{b_last:02x}, div={div})",
                        "is_jump_table": False,
                    }
                )
        else:
            continue

        # Check raw equality BEFORE placement
        before_cmp = bp.compare(src_bytes, tgt_bytes, rels)
        raw_equal_before_total += before_cmp["raw_equal_bytes"]

        # Apply placements to a copy of the original unlinked compiler bytes
        placed = bytearray(src_bytes)
        saved_orig_fields = []
        for pl in placements:
            off = pl["offset"]
            if pl["kind"] != 2 or pl["addend"] != -4:
                raise RuntimeError(f"Unexpected reloc kind/addend in {base_win['id']}: {pl}")
            saved_orig_fields.append((off, bytes(placed[off : off + 4])))
            disp = pl["dest_va"] - (start + off + 4)
            struct.pack_into("<i", placed, off, disp)

        placed_bytes = bytes(placed)
        # Must now be 100% raw-equal with ZERO remaining relocations!
        after_cmp = bp.compare(placed_bytes, tgt_bytes, [])
        if not after_cmp["raw_equal"] or placed_bytes != tgt_bytes:
            raise RuntimeError(
                f"Placement failed raw equality for {base_win['id']}: diffs={after_cmp['raw_difference_offsets'][:10]}"
            )

        # Control 1: Reversibility back to exact prior_candidate compiler bytes
        reversed_buf = bytearray(placed_bytes)
        for off, orig4 in saved_orig_fields:
            reversed_buf[off : off + 4] = orig4
        if sha256_hex(bytes(reversed_buf)) != base_win["source"]["body_sha256"]:
            raise RuntimeError(f"Reversibility failed for {base_win['id']}")
        total_reversals += 1

        # Control 2: +8 displacement shift on every single placement MUST fail raw equality
        for pl in placements:
            bad = bytearray(placed_bytes)
            off = pl["offset"]
            bad_disp = (pl["dest_va"] + 8) - (start + off + 4)
            struct.pack_into("<i", bad, off, bad_disp)
            if bytes(bad) == tgt_bytes:
                raise RuntimeError(f"+8 shift control failed for {base_win['id']}@{off}")
            total_shift_controls += 1
            if pl["is_jump_table"]:
                bad_jt = bytearray(placed_bytes)
                bad_jt_disp = (pl["dest_va"] + 4) - (start + off + 4)
                struct.pack_into("<i", bad_jt, off, bad_jt_disp)
                if bytes(bad_jt) == tgt_bytes:
                    raise RuntimeError(f"+4 JT shift control failed for {base_win['id']}@{off}")
                total_jt_shift_controls += 1

        # Control 3: 1-bit flip on byte 0 MUST fail raw equality
        flipped = bytearray(placed_bytes)
        flipped[0] ^= 0x01
        if bytes(flipped) == tgt_bytes:
            raise RuntimeError(f"1-bit flip control failed for {base_win['id']}")
        total_bitflip_controls += 1

        placed_offset = len(placed_buf)
        placed_buf.extend(placed_bytes)
        placed_sha = sha256_hex(placed_bytes)

        records.append(
            {
                "id": base_win["id"],
                "label": base_win["label"],
                "category": category,
                "start": start,
                "end": end,
                "start_hex": f"0x{start:x}",
                "end_hex": f"0x{end:x}",
                "length": length,
                "placed_offset": placed_offset,
                "compiler_body_sha256": base_win["source"]["body_sha256"],
                "placed_body_sha256": placed_sha,
                "target_body_sha256": base_win["target_body_sha256"],
                "raw_equal_before": before_cmp["raw_equal_bytes"],
                "raw_equal_after": length,
                "placements_count": len(placements),
                "placements": placements,
                "remaining_relocations": [],
            }
        )

        upgraded_windows.append(
            {
                "id": base_win["id"],
                "label": base_win["label"],
                "component": "evm",
                "target": "node115",
                "start": start,
                "end": end,
                "target_body_sha256": base_win["target_body_sha256"],
                "source": {
                    "path": f"{PACKET_REL}/placed.bin",
                    "encoding": "binary",
                    "offset": placed_offset,
                    "length": length,
                    "body_sha256": placed_sha,
                },
                "source_kind": base_win["source_kind"],
                "boundary_basis": base_win["boundary_basis"],
                "evidence": f"{PACKET_REL}/comparison.json",
                "relocations": None,
                "prior_candidate": base_win,
            }
        )

    placed_bin = bytes(placed_buf)
    total_bytes = sum(r["length"] for r in records)
    total_placed = sum(r["placements_count"] for r in records)

    comparison = {
        "schema_version": 1,
        "packet": "RE-011-i3918-evm-relocations-raw-equal",
        "issue": 3918,
        "component": "evm",
        "target": {
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
        },
        "summary": {
            "windows_upgraded": len(records),
            "newly_raw_equal_windows": len(records),
            "total_bytes": total_bytes,
            "raw_equal_bytes_before": raw_equal_before_total,
            "raw_equal_bytes_after": total_bytes,
            "raw_equal_bytes_gain": total_bytes - raw_equal_before_total,
            "relocations_placed": total_placed,
            "remaining_relocations": 0,
            "skipped_multi_hit_windows": len(skipped_multi),
            "placed_bin_sha256": sha256_hex(placed_bin),
            "controls": {
                "reversibility_verified": total_reversals,
                "plus8_shift_rejected": total_shift_controls,
                "plus4_jt_shift_rejected": total_jt_shift_controls,
                "bitflip_rejected": total_bitflip_controls,
            },
        },
        "skipped_multi_hit": skipped_multi,
        "records": records,
    }

    comp_bytes = (json.dumps(comparison, indent=2, sort_keys=True) + "\n").encode("utf-8")
    delta = {
        "evidence_sha256": {
            f"{PACKET_REL}/placed.bin": sha256_hex(placed_bin),
            f"{PACKET_REL}/comparison.json": sha256_hex(comp_bytes),
        },
        "windows": upgraded_windows,
    }
    return placed_bin, comparison, delta


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="Write placed.bin, comparison.json, previous.json, offline.log, and delta JSON")
    parser.add_argument("--check", action="store_true", help="Verify deterministic reproduction against committed packet files")
    parser.add_argument(
        "--delta-out",
        default=str(REPO_ROOT / "work/i3918/delta-batch2-evm-relocations-raw-equal.json"),
        help="Path to write byte-window delta JSON when --write is set",
    )
    args = parser.parse_args()

    if args.check:
        prev_doc = json.loads((PACKET_DIR / "previous.json").read_text(encoding="utf-8"))
        prior_windows = prev_doc["windows"]
    else:
        reg = _load_sharded_registry(REPO_ROOT, REGISTRY_PATH)
        prior_windows = [
            w for w in reg["windows"] if w.get("component") == "evm" and "dependency" not in w
        ]

    placed_bin, comparison, delta = place_and_verify(prior_windows)
    comp_text = json.dumps(comparison, indent=2, sort_keys=True) + "\n"
    sm = comparison["summary"]
    log_text = (
        f"Packet: RE-011-i3918-evm-relocations-raw-equal (issue #3918, component evm)\n"
        f"Target: {TARGET_REL} sha256={TARGET_SHA256}\n"
        f"Upgraded windows: {sm['windows_upgraded']} ({sm['newly_raw_equal_windows']} newly 100% raw-equal, 0 remaining relocs)\n"
        f"Bytes: {sm['total_bytes']} total | raw-equal {sm['raw_equal_bytes_before']} -> {sm['raw_equal_bytes_after']} (+{sm['raw_equal_bytes_gain']})\n"
        f"Relocations placed: {sm['relocations_placed']} (skipped multi-hit: {sm['skipped_multi_hit_windows']})\n"
        f"Controls: reversibility={sm['controls']['reversibility_verified']}/{sm['windows_upgraded']}, "
        f"+8 shift={sm['controls']['plus8_shift_rejected']}/{sm['relocations_placed']}, "
        f"+4 JT shift={sm['controls']['plus4_jt_shift_rejected']}/8, "
        f"1-bit flip={sm['controls']['bitflip_rejected']}/{sm['windows_upgraded']}\n"
    )

    if args.write:
        prev_ids = {w["prior_candidate"]["id"] for w in delta["windows"]} | {
            s["id"] for s in comparison["skipped_multi_hit"]
        }
        prev_used = [w.get("prior_candidate", w) for w in prior_windows if w["id"] in prev_ids]
        (PACKET_DIR / "placed.bin").write_bytes(placed_bin)
        (PACKET_DIR / "comparison.json").write_text(comp_text, encoding="utf-8")
        (PACKET_DIR / "previous.json").write_text(
            json.dumps({"schema_version": 1, "windows": prev_used}, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        (PACKET_DIR / "offline.log").write_text(log_text, encoding="utf-8")
        delta_path = Path(args.delta_out)
        delta_path.parent.mkdir(parents=True, exist_ok=True)
        delta_path.write_text(json.dumps(delta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(log_text, end="")
        print(f"Wrote placed.bin, comparison.json, previous.json, offline.log, and {delta_path}")
        return 0

    if args.check:
        if (PACKET_DIR / "placed.bin").read_bytes() != placed_bin:
            raise RuntimeError("Recomputed placed.bin differs from committed placed.bin")
        if json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8")) != comparison:
            raise RuntimeError("Recomputed comparison.json differs from committed comparison.json")
        print(log_text, end="")
        print("CHECK PASS: deterministic blind placement matches committed placed.bin & comparison.json identically.")
        return 0

    print(log_text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
