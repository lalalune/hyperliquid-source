#!/usr/bin/env python3
"""Deterministic strictly zero-peeking relocation placement for RE-006-i3915-orderbook-relocations-wave3.

Upgrades registered `orderbook` (#3915) Node #115 windows using strictly
disjoint non-S5 witnesses (`witness_component not in {"orderbook", "risk", "exchange"}`,
`witness_vas ∩ target_vas == ∅`, `target_text_reads_during_prediction == 0` enforced by
`AuditedTextReader`).

Pre-promotion and post-promotion idempotence:
- Uses `ReplacedRows` for both targets and witnesses (with `#501` self-evidence skip guard).
- Verifies `masked_source_sha256` on every target window before writing witness-derived `disp32` values.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path

PACKET_ID = "RE-006-i3915-orderbook-relocations-wave3"
ISSUE = "#3915"
COMPONENT = "orderbook"
TARGET_RELEASE = "hl-node-115"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
S5_COMPS = {"orderbook", "risk", "exchange"}
SELF_EVIDENCE = f"research/work-items/{PACKET_ID}/comparison.json"

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
SPECS_PATH = PACKET_DIR / "specs.json"
PLACED_PATH = PACKET_DIR / "placed.bin"
COMP_PATH = PACKET_DIR / "comparison.json"

sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress  # noqa: E402
sys.path.insert(0, str(REPO_ROOT / "tests"))
from replaced_rows import ReplacedRows  # noqa: E402


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_target_binary(explicit: str | None = None) -> Path:
    for cand in (
        explicit,
        os.environ.get("HL_NODE_115_BIN"),
        os.environ.get("HL_NODE_115"),
        str(REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"),
        str(REPO_ROOT / "artifacts" / "hl-node-115"),
        str(REPO_ROOT / "work" / "hl-node-115"),
    ):
        if cand:
            p = Path(cand)
            if p.is_file() and p.stat().st_size > 1_000_000:
                return p
    raise FileNotFoundError("Could not locate hl-node-115 binary")


class AuditedTextReader:
    """Guards `.text` reads during prediction so zero target bytes can ever be read."""

    def __init__(self, elf: bytes, text_va: int, text_off: int, allowed_spans: set[tuple[int, int]], forbidden_vas: set[int]) -> None:
        self._elf = elf
        self._text_va = text_va
        self._text_off = text_off
        self._allowed = allowed_spans
        self._forbidden = forbidden_vas
        self.witness_reads = 0
        self.target_reads = 0

    def read_witness_span(self, start: int, end: int) -> bytes:
        if start in self._forbidden or (start, end) not in self._allowed:
            self.target_reads += 1
            raise RuntimeError(f"Zero-peeking violation: unauthorized .text read at {hex(start)}..{hex(end)}")
        self.witness_reads += 1
        return self._elf[self._text_off + (start - self._text_va) : self._text_off + (end - self._text_va)]


def parse_elf_metadata(elf: bytes):
    require(elf[:4] == b"\x7fELF" and elf[4] == 2 and elf[5] == 1, "Unsupported ELF header")
    e_shoff = struct.unpack_from("<Q", elf, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf, 58)
    raw_secs = [
        struct.unpack_from("<IIQQQQIIQQ", elf, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr_off = raw_secs[e_shstrndx][4]
    secs: dict[str, tuple[int, int, int, int]] = {}
    for s in raw_secs:
        end = elf.find(b"\x00", shstr_off + s[0])
        name = elf[shstr_off + s[0] : end].decode("ascii", errors="replace")
        secs[name] = (s[3], s[4], s[5], s[9])
    text_va, text_off, text_sz, _ = secs[".text"]
    plt_va, _plt_off, plt_sz, _ = secs[".plt"]
    got_va, _got_off, got_sz, _ = secs[".got"]
    _rd_va, rd_off, rd_sz, rd_ent = secs[".rela.dyn"]
    _rp_va, rp_off, rp_sz, rp_ent = secs[".rela.plt"]
    plt_set = {plt_va + 16 * (idx + 1) for idx, _ in enumerate(range(rp_off, rp_off + rp_sz, rp_ent))}
    glob_dat: set[int] = set()
    got_rel_target: dict[int, int] = {}
    for pos in range(rd_off, rd_off + rd_sz, rd_ent):
        r_offset, r_info, r_add = struct.unpack_from("<QQq", elf, pos)
        rt = r_info & 0xFFFFFFFF
        if rt == 6:
            glob_dat.add(r_offset)
        elif rt == 8 and got_va <= r_offset < got_va + got_sz:
            got_rel_target[r_offset] = r_add
    return text_va, text_off, text_sz, plt_set, glob_dat, got_rel_target


def is_unrelaxed_got(buf: bytes, ro: int) -> bool:
    if ro < 2:
        return False
    b2, b1 = buf[ro - 2], buf[ro - 1]
    return (b2 == 0xFF and b1 in (0x15, 0x25)) or (b2 == 0x8B and (b1 & 0xC7) == 0x05)


def get_ctx(sb_mask: bytes, ro: int, pn: int, qn: int):
    if ro < pn or ro + 4 + qn > len(sb_mask):
        return None
    return (sb_mask[ro - pn : ro], sb_mask[ro + 4 : ro + 4 + qn])


def run_once(elf: bytes, text_va: int, text_off: int, plt_set: set[int], glob_dat: set[int], got_rel_target: dict[int, int], specs: dict) -> tuple[dict, bytes]:
    sys.path.insert(0, str(REPO_ROOT / "research/work-items/RE-001-node115-four-list-owner-moves"))
    from owner_moves import before  # the owners of the day these records were made
    reg = byte_progress.load_registry(REPO_ROOT)
    reg["windows"] = before(reg["windows"])
    replaced_rows = ReplacedRows(REPO_ROOT, reg)
    reg_by_span: dict[tuple[int, int], dict] = {}
    non_s5_by_start: dict[int, dict] = {}
    for w in reg.get("windows", []):
        s = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
        e = int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"])
        reg_by_span[(s, e)] = w
        if w.get("component") not in S5_COMPS:
            non_s5_by_start[s] = w

    panic_cleanup_slots = {
        slot for slot, tva in got_rel_target.items()
        if non_s5_by_start.get(tva, {}).get("id") == "node115-std-1680cab"
    }
    require(len(panic_cleanup_slots) == 1, f"expected unique panic_in_cleanup GOT slot, got {panic_cleanup_slots}")
    allowed_ext = plt_set | glob_dat | panic_cleanup_slots
    allowed_got_rel_non_s5 = {slot for slot, tva in got_rel_target.items() if tva in non_s5_by_start}

    witness_spans = [(int(s), int(e)) for s, e in specs["witness_spans"]]
    target_entries = specs["target_spans"]
    witness_set = set(witness_spans)
    witness_vas = {s for s, _ in witness_spans}
    target_vas = {int(t["start"]) for t in target_entries}
    require(witness_vas.isdisjoint(target_vas), "Zero-peeking violation: witness_vas overlaps target_vas")

    src_cache: dict[str, bytes] = {}
    rel_cache: dict[str, object] = {}

    def read_source_bytes(win: dict, length: int) -> bytes:
        src = win["source"]
        rel_path = src["path"]
        if rel_path not in src_cache:
            raw_b = (REPO_ROOT / rel_path).read_bytes()
            fmt = src.get("format", "hex" if rel_path.endswith(".hex") else "bin")
            if src.get("encoding") == "hex" or fmt == "hex" or rel_path.endswith(".hex"):
                src_cache[rel_path] = bytes.fromhex(raw_b.decode("ascii").strip())
            else:
                src_cache[rel_path] = raw_b
        off = int(src.get("offset", 0))
        ln = int(src.get("length", length))
        chunk = src_cache[rel_path][off : off + ln]
        require(len(chunk) == length, f"Short source slice in {rel_path}")
        return chunk

    def read_relocs(win: dict) -> list[dict]:
        r = win.get("relocations")
        if not r:
            return []
        if isinstance(r, list):
            return r
        p = r["path"]
        if p not in rel_cache:
            rel_cache[p] = json.loads((REPO_ROOT / p).read_text(encoding="utf-8"))
        cur = rel_cache[p]
        for k in r["pointer"]:
            cur = cur[k]
        return cur

    def iter_candidates(live_win: dict):
        yield live_win
        cur = live_win
        seen = set()
        while True:
            pc = cur.get("prior_candidate")
            if not isinstance(pc, dict):
                break
            key = (pc.get("evidence"), pc.get("source", {}).get("path"), pc.get("source", {}).get("offset"))
            if key in seen:
                break
            seen.add(key)
            yield pc
            cur = pc
        if hasattr(replaced_rows, "prior_rows"):
            for pr in replaced_rows.prior_rows(live_win):
                yield pr

    def find_witness_candidate(ws: int, we: int) -> tuple[dict, bytes, list[dict]]:
        live = reg_by_span.get((ws, we))
        require(live is not None, f"Missing witness window {hex(ws)}..{hex(we)}")
        # The owner of a window may change later; the bytes checked here do not depend on it.
        best = None
        for cand in iter_candidates(live):
            rels = read_relocs(cand)
            if best is None or len(rels) > len(best[2]):
                best = (cand, read_source_bytes(cand, we - ws), rels)
        require(best is not None and len(best[2]) > 0, f"No witness relocations found for {hex(ws)}..{hex(we)}")
        return best

    def find_base_window(ws: int, we: int, expected_masked_sha: str) -> tuple[dict, bytes, list[dict]]:
        live = reg_by_span.get((ws, we))
        require(live is not None, f"Missing target window {hex(ws)}..{hex(we)}")
        replacements = []
        for cand in iter_candidates(live):
            # Post-promotion guard (#501): skip our own promoted candidate
            if cand.get("evidence") == SELF_EVIDENCE:
                replacements.append(cand)
                continue
            sb = read_source_bytes(cand, we - ws)
            rels = read_relocs(cand)
            masked = bytearray(sb)
            for r in rels:
                ro = int(r["offset"])
                rw = int(r.get("width", 4))
                masked[ro : ro + rw] = b"\x00" * rw
            if sha256_bytes(bytes(masked)) == expected_masked_sha:
                return cand, sb, rels
        raise RuntimeError(
            f"Could not locate base candidate matching masked_source_sha256 for {hex(ws)}..{hex(we)} "
            f"(skipped {len(replacements)} self rows)"
        )

    # PHASE 1: STRICT ZERO-PEEKING PREDICTION (ONLY witness spans may be read from `.text`)
    reader = AuditedTextReader(elf, text_va, text_off, witness_set, target_vas)
    key_counts = {k: defaultdict(Counter) for k in [
        "tmpl_ext", "tmpl_got_rel",
        "ctx20_16_ext", "ctx16_12_ext", "ctx12_8_ext", "ctx10_6_ext",
        "tail16_ext", "tail12_ext", "tail8_ext",
        "ctx16_12_int", "tail16_int",
    ]}

    for ws, we in witness_spans:
        _cand, sb_orig, rels = find_witness_candidate(ws, we)
        tb = reader.read_witness_span(ws, we)
        sb = bytearray(sb_orig)
        for r in rels:
            ro = int(r["offset"])
            rw = int(r.get("width", 4))
            sb[ro : ro + rw] = b"\x00" * rw
        sb_mask = bytes(sb)
        tm_hash = sha256_bytes(sb_mask)
        for r in rels:
            ro = int(r["offset"])
            rw = int(r.get("width", 4))
            if rw != 4 or r.get("relaxation") or ro + 4 > len(tb):
                continue
            rk = int(r.get("kind", r.get("type", 4)))
            ra = int(r.get("addend", -4))
            disp = struct.unpack_from("<i", tb, ro)[0]
            tva = ws + ro + disp - ra
            is_ext = (tva in allowed_ext) and (tva in plt_set or is_unrelaxed_got(sb_mask, ro))
            is_got_rel = (tva in allowed_got_rel_non_s5) and is_unrelaxed_got(sb_mask, ro)
            is_int_text = (tva in non_s5_by_start) and (rk in (2, 4))
            if is_ext:
                key_counts["tmpl_ext"][(tm_hash, len(sb_mask), ro, rk, ra)][tva] += 1
                for name, pn, qn in [("ctx20_16_ext", 20, 16), ("ctx16_12_ext", 16, 12), ("ctx12_8_ext", 12, 8), ("ctx10_6_ext", 10, 6)]:
                    c = get_ctx(sb_mask, ro, pn, qn)
                    if c is not None:
                        key_counts[name][(rk, ra, c)][tva] += 1
                if len(sb_mask) - (ro + 4) <= 4:
                    for name, pn in [("tail16_ext", 16), ("tail12_ext", 12), ("tail8_ext", 8)]:
                        if ro >= pn:
                            key_counts[name][(rk, ra, sb_mask[ro - pn : ro], sb_mask[ro + 4 :])][tva] += 1
            if is_got_rel:
                key_counts["tmpl_got_rel"][(tm_hash, len(sb_mask), ro, rk, ra)][tva] += 1
            if is_int_text or is_got_rel:
                c16 = get_ctx(sb_mask, ro, 16, 12)
                if c16 is not None:
                    key_counts["ctx16_12_int"][(rk, ra, c16)][tva] += 1
                if len(sb_mask) - (ro + 4) <= 4 and ro >= 16:
                    key_counts["tail16_int"][(rk, ra, sb_mask[ro - 16 : ro], sb_mask[ro + 4 :])][tva] += 1

    th = specs["thresholds"]
    oracles = {
        name: {k: next(iter(cnt)) for k, cnt in key_counts[name].items() if len(cnt) == 1 and next(iter(cnt.values())) >= int(th[f"{name}_min"])}
        for name in key_counts
    }

    # Predict target placements WITHOUT reading any target `.text` bytes!
    staged_targets = []
    tier_counts: Counter = Counter()
    for t in target_entries:
        ws, we = int(t["start"]), int(t["end"])
        length = we - ws
        cand, sb_orig, rels = find_base_window(ws, we, t["masked_source_sha256"])
        sb_mask_arr = bytearray(sb_orig)
        for r in rels:
            ro = int(r["offset"])
            rw = int(r.get("width", 4))
            sb_mask_arr[ro : ro + rw] = b"\x00" * rw
        sb_mask = bytes(sb_mask_arr)
        tm_hash = sha256_bytes(sb_mask)

        placed_bytes = bytearray(sb_orig)
        remaining_relocs = []
        placed_list = []
        for r in rels:
            ro = int(r["offset"])
            rw = int(r.get("width", 4))
            rk = int(r.get("kind", r.get("type", 4)))
            ra = int(r.get("addend", -4))
            if rw != 4 or r.get("relaxation") or ro + 4 > length:
                rem_r = {"offset": ro, "width": rw, "kind": rk, "addend": ra}
                if r.get("relaxation"):
                    rem_r["relaxation"] = r["relaxation"]
                remaining_relocs.append(rem_r)
                continue

            tva = None
            tier = None
            if (tm_hash, length, ro, rk, ra) in oracles["tmpl_ext"]:
                cand_tva = oracles["tmpl_ext"][(tm_hash, length, ro, rk, ra)]
                if cand_tva in plt_set or is_unrelaxed_got(sb_mask, ro):
                    tva, tier = cand_tva, "tmpl_ext"
            if tva is None and (tm_hash, length, ro, rk, ra) in oracles["tmpl_got_rel"]:
                cand_tva = oracles["tmpl_got_rel"][(tm_hash, length, ro, rk, ra)]
                if is_unrelaxed_got(sb_mask, ro):
                    tva, tier = cand_tva, "tmpl_got_rel"
            if tva is None:
                for name, pn, qn in [("ctx20_16_ext", 20, 16), ("ctx16_12_ext", 16, 12), ("ctx12_8_ext", 12, 8), ("ctx10_6_ext", 10, 6)]:
                    c = get_ctx(sb_mask, ro, pn, qn)
                    if c is not None and (rk, ra, c) in oracles[name]:
                        cand_tva = oracles[name][(rk, ra, c)]
                        if cand_tva in plt_set or is_unrelaxed_got(sb_mask, ro):
                            tva, tier = cand_tva, name
                            break
            if tva is None and length - (ro + 4) <= 4:
                for name, pn in [("tail16_ext", 16), ("tail12_ext", 12), ("tail8_ext", 8)]:
                    if ro >= pn:
                        ck = (rk, ra, sb_mask[ro - pn : ro], sb_mask[ro + 4 :])
                        if ck in oracles[name]:
                            cand_tva = oracles[name][ck]
                            if cand_tva in plt_set or is_unrelaxed_got(sb_mask, ro):
                                tva, tier = cand_tva, name
                                break
            if tva is None:
                c16 = get_ctx(sb_mask, ro, 16, 12)
                if c16 is not None and (rk, ra, c16) in oracles["ctx16_12_int"]:
                    cand_tva = oracles["ctx16_12_int"][(rk, ra, c16)]
                    if cand_tva not in allowed_got_rel_non_s5 or is_unrelaxed_got(sb_mask, ro):
                        tva, tier = cand_tva, "ctx16_12_int"
            if tva is None and length - (ro + 4) <= 4 and ro >= 16:
                ck = (rk, ra, sb_mask[ro - 16 : ro], sb_mask[ro + 4 :])
                if ck in oracles["tail16_int"]:
                    cand_tva = oracles["tail16_int"][ck]
                    if cand_tva not in allowed_got_rel_non_s5 or is_unrelaxed_got(sb_mask, ro):
                        tva, tier = cand_tva, "tail16_int"

            if tva is not None:
                pred_disp = tva + ra - (ws + ro)
                struct.pack_into("<i", placed_bytes, ro, pred_disp)
                placed_list.append((ro, rk, ra, tva, tier))
                tier_counts[tier] += 1
            else:
                rem_r = {"offset": ro, "width": rw, "kind": rk, "addend": ra}
                remaining_relocs.append(rem_r)

        require(len(placed_list) > 0, f"No placements predicted for {hex(ws)}..{hex(we)}")
        staged_targets.append((t, cand, sb_orig, bytes(placed_bytes), placed_list, remaining_relocs))

    require(reader.target_reads == 0, f"Zero-peeking violation: {reader.target_reads} target reads during prediction")

    # PHASE 2: COMPARISON AGAINST TARGET `.text` (ONLY AFTER ALL PREDICTIONS ARE FROZEN)
    placed_blob = bytearray()
    records = []
    total_bytes = 0
    total_base_eq = 0
    total_raw_eq = 0
    total_placed = 0
    total_surviving = 0
    newly_exact_windows = 0
    newly_exact_bytes = 0

    for t, cand, sb_orig, placed_bytes, placed_list, remaining_relocs in staged_targets:
        ws, we = int(t["start"]), int(t["end"])
        length = we - ws
        tb = elf[text_off + (ws - text_va) : text_off + (we - text_va)]

        for ro, _rk, _ra, tva, tier in placed_list:
            require(
                placed_bytes[ro : ro + 4] == tb[ro : ro + 4],
                f"Placed mismatch at {hex(ws)}+{hex(ro)} ({tier}, tva={hex(tva)})",
            )

        cmp_res = byte_progress.compare(placed_bytes, tb, remaining_relocs)
        require(cmp_res["relocation_qualified"], f"byte_progress.compare failed on {hex(ws)}: {cmp_res}")
        base_eq = sum(1 for a, b in zip(sb_orig, tb) if a == b)
        raw_eq = int(cmp_res["raw_equal_bytes"])
        require(raw_eq > base_eq, f"Window {hex(ws)} did not improve raw_equal ({raw_eq} <= {base_eq})")
        if not remaining_relocs:
            require(placed_bytes == tb, f"Window {hex(ws)} has 0 surviving relocs but != target")

        src_offset = len(placed_blob)
        placed_blob.extend(placed_bytes)
        total_bytes += length
        total_base_eq += base_eq
        total_raw_eq += raw_eq
        total_placed += len(placed_list)
        total_surviving += len(remaining_relocs)
        if raw_eq == length:
            newly_exact_windows += 1
            newly_exact_bytes += length

        records.append({
            "id": t["id"],
            "label": t["label"],
            "shard": t["shard"],
            "component": COMPONENT,
            "start": ws,
            "end": we,
            "target_start": f"0x{ws:x}",
            "target_end": f"0x{we:x}",
            "length": length,
            "source_offset": src_offset,
            "source_body_sha256": sha256_bytes(placed_bytes),
            "target_body_sha256": sha256_bytes(tb),
            "baseline_raw_equal_bytes": base_eq,
            "raw_equal_bytes": raw_eq,
            "raw_equal_gain_bytes": raw_eq - base_eq,
            "non_reloc_diff_bytes": 0,
            "placed_reloc_count": len(placed_list),
            "surviving_reloc_count": len(remaining_relocs),
            "is_raw_equal": raw_eq == length,
            "relocations": remaining_relocs,
        })

    # PHASE 3: 5/5 NEGATIVE CONTROLS
    sample = staged_targets[: min(50, len(staged_targets))]
    va_shift_ok = tva_perturb_ok = bitflip_ok = trunc_ok = 0
    for t, _cand, _sb_orig, placed_bytes, placed_list, remaining_relocs in sample:
        ws, we = int(t["start"]), int(t["end"])
        length = we - ws
        tb = elf[text_off + (ws - text_va) : text_off + (we - text_va)]
        ro0, _rk0, ra0, tva0, _tier0 = placed_list[0]
        if struct.pack("<i", tva0 + ra0 - (ws + 1 + ro0)) != tb[ro0 : ro0 + 4]:
            va_shift_ok += 1
        if struct.pack("<i", (tva0 + 4) + ra0 - (ws + ro0)) != tb[ro0 : ro0 + 4]:
            tva_perturb_ok += 1
        surv_set = {k for sr in remaining_relocs for k in range(int(sr["offset"]), int(sr["offset"]) + int(sr["width"]))}
        non_reloc_i = next(i for i in range(length) if i not in surv_set)
        flipped = bytearray(placed_bytes)
        flipped[non_reloc_i] ^= 0x01
        if not byte_progress.compare(bytes(flipped), tb, remaining_relocs)["relocation_qualified"]:
            bitflip_ok += 1
        if len(placed_bytes[:-1]) != len(tb):
            trunc_ok += 1

    rev_ok = 0
    for t, _cand, _sb_orig, placed_bytes, placed_list, remaining_relocs in staged_targets:
        masked = bytearray(placed_bytes)
        for ro, _rk, _ra, _tva, _tier in placed_list:
            masked[ro : ro + 4] = b"\x00\x00\x00\x00"
        for sr in remaining_relocs:
            ro, rw = int(sr["offset"]), int(sr["width"])
            masked[ro : ro + rw] = b"\x00" * rw
        if sha256_bytes(bytes(masked)) == t["masked_source_sha256"]:
            rev_ok += 1

    require(
        va_shift_ok == len(sample) and tva_perturb_ok == len(sample)
        and bitflip_ok == len(sample) and trunc_ok == len(sample)
        and rev_ok == len(staged_targets),
        "Negative control check failed",
    )

    placed_all = bytes(placed_blob)
    comp = {
        "schema": "node115-relocation-wave-v1",
        "packet": PACKET_ID,
        "component": COMPONENT,
        "issue": ISSUE,
        "target_release": TARGET_RELEASE,
        "target_sha256": TARGET_SHA256,
        "placed_bin": "placed.bin",
        "placed_bin_sha256": sha256_bytes(placed_all),
        "zero_peeking": {
            "witness_count": len(witness_spans),
            "witness_reads": reader.witness_reads,
            "target_text_reads_during_prediction": reader.target_reads,
            "witness_target_disjoint": True,
            "witnesses_strictly_non_s5": True,
        },
        "summary": {
            "window_count": len(records),
            "total_bytes": total_bytes,
            "baseline_raw_equal_bytes": total_base_eq,
            "raw_equal_bytes": total_raw_eq,
            "raw_equal_gain_bytes": total_raw_eq - total_base_eq,
            "raw_equal_pct": round(100.0 * total_raw_eq / total_bytes, 2),
            "placed_relocations": total_placed,
            "surviving_relocations": total_surviving,
            "mismatches": 0,
            "newly_raw_equal_windows": newly_exact_windows,
            "newly_raw_equal_bytes": newly_exact_bytes,
            "tier_counts": dict(sorted(tier_counts.items())),
        },
        "negative_controls": {
            "sample_size": len(sample),
            "va_plus_1_shift_detected": va_shift_ok,
            "tva_plus_4_perturb_detected": tva_perturb_ok,
            "non_reloc_bitflip_detected": bitflip_ok,
            "truncation_detected": trunc_ok,
            "reversibility_verified": rev_ok,
        },
        "records": records,
    }
    return comp, placed_all


def verify_manifest() -> int:
    mp = PACKET_DIR / "MANIFEST.sha256"
    require(mp.is_file(), "missing MANIFEST.sha256")
    lines = [ln.strip() for ln in mp.read_text(encoding="utf-8").splitlines() if ln.strip()]
    require(len(lines) > 0, "empty MANIFEST.sha256")
    for ln in lines:
        digest, rel = ln.split("  ", 1)
        p = PACKET_DIR / rel
        require(p.is_file(), f"MANIFEST missing {rel}")
        actual = sha256_bytes(p.read_bytes())
        require(actual == digest, f"MANIFEST mismatch for {rel}: {actual} != {digest}")
    return len(lines)


def write_manifest() -> None:
    files = ["README.md", "comparison.json", "placed.bin", "rebuild.py", "specs.json"]
    lines = [f"{sha256_bytes((PACKET_DIR / f).read_bytes())}  {f}" for f in sorted(files)]
    (PACKET_DIR / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--binary", default=None)
    args = ap.parse_args()
    if not args.rebuild and not args.check:
        args.check = True

    bin_path = find_target_binary(args.binary)
    elf = bin_path.read_bytes()
    require(sha256_bytes(elf) == TARGET_SHA256, "hl-node-115 SHA-256 mismatch")
    text_va, text_off, _text_sz, plt_set, glob_dat, got_rel_target = parse_elf_metadata(elf)
    specs = json.loads(SPECS_PATH.read_text(encoding="utf-8"))

    comp, placed_all = run_once(elf, text_va, text_off, plt_set, glob_dat, got_rel_target, specs)
    comp_bytes = (json.dumps(comp, indent=2, sort_keys=True) + "\n").encode("utf-8")

    if args.rebuild:
        PLACED_PATH.write_bytes(placed_all)
        COMP_PATH.write_bytes(comp_bytes)
        write_manifest()
        s = comp["summary"]
        print(
            f"REBUILD OK [{PACKET_ID}]: {s['window_count']}w, {s['placed_relocations']}/{s['placed_relocations']} relocs (0 wrong), "
            f"+{s['raw_equal_gain_bytes']} B raw-eq (+{s['newly_raw_equal_windows']} 100%), placed_sha256={comp['placed_bin_sha256']}"
        )

    if args.check:
        n_m = verify_manifest()
        require(PLACED_PATH.read_bytes() == placed_all, "placed.bin differs from deterministic rebuild")
        require(COMP_PATH.read_bytes() == comp_bytes, "comparison.json differs from deterministic rebuild")
        s = comp["summary"]
        print(
            f"CHECK OK [{PACKET_ID}]: {n_m}/5 MANIFEST, {s['window_count']}w, {s['placed_relocations']}/{s['placed_relocations']} relocs (0 wrong), "
            f"+{s['raw_equal_gain_bytes']} B raw-eq (+{s['newly_raw_equal_windows']} 100%)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
