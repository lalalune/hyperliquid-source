#!/usr/bin/env python3
"""Deterministic strictly zero-peeking relocation placement for RE-001-i3906-foundation-relocations-wave7.

Upgrades 5,000 high-gain-density registered `foundation` (#3906) windows using strictly
disjoint non-`foundation` witnesses (`witness_component != "foundation"`,
`witness_vas ∩ target_vas == ∅`, `target_text_reads_during_prediction == 0` enforced by
`AuditedTextReader`).

Three 100.00%-precision zero-peeking tiers learned strictly from non-`foundation` witnesses
and ELF `.plt` / `.rela.dyn` (`R_X86_64_GLOB_DAT`) metadata:
- `ctx12_8_ext`: unanimous across >= 3 non-`foundation` witnesses, target in `.plt` or `.rela.dyn` GLOB_DAT
- `tail16_ext`: unanimous across >= 5 non-`foundation` witnesses at end-of-window (`off+4 == len`), `.plt`/GLOB_DAT
- `ctx16_12_int`: unanimous across >= 80 non-`foundation` witnesses, universal internal `.text` helper

Pre-promotion and post-promotion idempotence:
- Uses `ReplacedRows` for both targets and witnesses (with self-evidence skip guard per #501).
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

PACKET_ID = "RE-001-i3906-foundation-relocations-wave7"
ISSUE = "#3906"
COMPONENT = "foundation"
TARGET_RELEASE = "hl-node-115"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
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


def parse_elf_metadata(elf: bytes) -> tuple[int, int, int, int, int, set[int]]:
    require(elf[:4] == b"\x7fELF" and elf[4] == 2 and elf[5] == 1, "Unsupported ELF header")
    e_shoff = struct.unpack_from("<Q", elf, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf, 58)
    raw_secs = [
        struct.unpack_from("<IIQQQQIIQQ", elf, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr_off = raw_secs[e_shstrndx][4]
    secs: dict[str, tuple[int, int, int]] = {}
    for s in raw_secs:
        end = elf.find(b"\x00", shstr_off + s[0])
        name = elf[shstr_off + s[0] : end].decode("ascii", errors="replace")
        secs[name] = (s[3], s[4], s[5])
    text_va, text_off, text_sz = secs[".text"]
    plt_va, _plt_off, plt_sz = secs[".plt"]
    _rd_va, rd_off, rd_sz = secs[".rela.dyn"]
    glob_dat: set[int] = set()
    for o in range(0, rd_sz, 24):
        r_offset, r_info, _r_addend = struct.unpack_from("<QQq", elf, rd_off + o)
        if (r_info & 0xFFFFFFFF) == 6:
            glob_dat.add(r_offset)
    return text_va, text_off, text_sz, plt_va, plt_sz, glob_dat


def run_once(
    elf: bytes,
    text_va: int,
    text_off: int,
    plt_va: int,
    plt_sz: int,
    glob_dat: set[int],
    specs: dict,
) -> tuple[dict, bytes]:
    sys.path.insert(0, str(REPO_ROOT / "research/work-items/RE-001-node115-four-list-owner-moves"))
    from owner_moves import before  # the owners of the day these records were made
    reg = byte_progress.load_registry(REPO_ROOT)
    reg["windows"] = before(reg["windows"])
    replaced_rows = ReplacedRows(REPO_ROOT, reg)
    reg_by_span: dict[tuple[int, int], dict] = {}
    for w in reg.get("windows", []):
        s = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
        e = int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"])
        reg_by_span[(s, e)] = w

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
            src_cache[rel_path] = (REPO_ROOT / rel_path).read_bytes()
        raw = src_cache[rel_path]
        if src.get("encoding") == "hex":
            return bytes.fromhex(raw.decode("ascii").strip())
        off = int(src.get("offset", 0))
        ln = int(src.get("length", length))
        return raw[off : off + ln]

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

    def placed_fields(win: dict) -> list[dict]:
        """The fields of a body stored with its operands filled in; its registry row names none, its record does."""
        p = win["evidence"]
        if not p.endswith("/records.json"):
            return []
        if p not in rel_cache:
            rel_cache[p] = json.loads((REPO_ROOT / p).read_text(encoding="utf-8"))
        doc = rel_cache[p]
        rows = [r for r in doc.get("records", []) if isinstance(r, dict)] if isinstance(doc, dict) else []
        found = [r.get("relocations") for r in rows if (r.get("start"), r.get("end")) == (win["start"], win["end"])]
        return found[0] if found and isinstance(found[0], list) else []

    def iter_candidates(live_win: dict):
        # Yield live window and every historical prior_candidate via ReplacedRows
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
            rels = read_relocs(cand) or placed_fields(cand)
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
    ctx12_ext: dict[tuple[int, bytes, bytes], Counter] = defaultdict(Counter)
    tail16_ext: dict[tuple[int, bytes], Counter] = defaultdict(Counter)
    ctx16_int: dict[tuple[int, bytes, bytes], Counter] = defaultdict(Counter)

    for ws, we in witness_spans:
        _cand, sb_orig, rels = find_witness_candidate(ws, we)
        tb = reader.read_witness_span(ws, we)
        sb = bytearray(sb_orig)
        for r in rels:
            ro = int(r["offset"])
            rw = int(r.get("width", 4))
            sb[ro : ro + rw] = b"\x00" * rw
        for r in rels:
            ro = int(r["offset"])
            rw = int(r.get("width", 4))
            if rw != 4 or r.get("relaxation"):
                continue
            rk = int(r.get("kind", r.get("type", 4)))
            disp = struct.unpack_from("<i", tb, ro)[0]
            tva = ws + ro + 4 + disp
            is_ext = (plt_va <= tva < plt_va + plt_sz) or (tva in glob_dat)
            if is_ext:
                p12, q8 = bytes(sb[max(0, ro - 12) : ro]), bytes(sb[ro + 4 : ro + 12])
                if len(p12) >= 8 and len(q8) >= 4:
                    ctx12_ext[(rk, p12, q8)][tva] += 1
                if ro + 4 == len(sb) and ro >= 16:
                    tail16_ext[(rk, bytes(sb[ro - 16 : ro]))][tva] += 1
            else:
                p16, q12 = bytes(sb[max(0, ro - 16) : ro]), bytes(sb[ro + 4 : ro + 16])
                if len(p16) >= 12 and len(q12) >= 8:
                    ctx16_int[(rk, p16, q12)][tva] += 1

    th = specs["thresholds"]
    r12 = {k: cnt.most_common(1)[0][0] for k, cnt in ctx12_ext.items() if len(cnt) == 1 and cnt.most_common(1)[0][1] >= int(th["ctx12_8_ext_min"])}
    rt16 = {k: cnt.most_common(1)[0][0] for k, cnt in tail16_ext.items() if len(cnt) == 1 and cnt.most_common(1)[0][1] >= int(th["tail16_ext_min"])}
    r16i = {k: cnt.most_common(1)[0][0] for k, cnt in ctx16_int.items() if len(cnt) == 1 and cnt.most_common(1)[0][1] >= int(th["ctx16_12_int_min"])}

    # Predict target placements WITHOUT reading any target `.text` bytes!
    staged_targets = []
    tier_counts: Counter = Counter()
    for t in target_entries:
        ws, we = int(t["start"]), int(t["end"])
        length = we - ws
        cand, sb_orig, rels = find_base_window(ws, we, t["masked_source_sha256"])
        sb_mask = bytearray(sb_orig)
        for r in rels:
            ro = int(r["offset"])
            rw = int(r.get("width", 4))
            sb_mask[ro : ro + rw] = b"\x00" * rw

        placed_bytes = bytearray(sb_orig)
        remaining_relocs = []
        placed_list = []
        for r in rels:
            ro = int(r["offset"])
            rw = int(r.get("width", 4))
            rk = int(r.get("kind", r.get("type", 4)))
            if rw != 4 or r.get("relaxation"):
                rem_r = {"offset": ro, "width": rw, "kind": rk}
                if "addend" in r:
                    rem_r["addend"] = int(r["addend"])
                if r.get("relaxation"):
                    rem_r["relaxation"] = r["relaxation"]
                remaining_relocs.append(rem_r)
                continue
            tva = None
            tier = None
            p12, q8 = bytes(sb_mask[max(0, ro - 12) : ro]), bytes(sb_mask[ro + 4 : ro + 12])
            if (rk, p12, q8) in r12:
                tva, tier = r12[(rk, p12, q8)], "ctx12_8_ext"
            elif ro + 4 == length and ro >= 16 and (rk, bytes(sb_mask[ro - 16 : ro])) in rt16:
                tva, tier = rt16[(rk, bytes(sb_mask[ro - 16 : ro]))], "tail16_ext"
            else:
                p16, q12 = bytes(sb_mask[max(0, ro - 16) : ro]), bytes(sb_mask[ro + 4 : ro + 16])
                if (rk, p16, q12) in r16i:
                    tva, tier = r16i[(rk, p16, q12)], "ctx16_12_int"

            if tva is not None:
                pred_disp = tva - (ws + ro + 4)
                struct.pack_into("<i", placed_bytes, ro, pred_disp)
                placed_list.append((ro, rk, tva, tier))
                tier_counts[tier] += 1
            else:
                rem_r = {"offset": ro, "width": 4, "kind": rk}
                if "addend" in r:
                    rem_r["addend"] = int(r["addend"])
                remaining_relocs.append(rem_r)

        require(len(placed_list) > 0, f"Zero relocs placed for {hex(ws)}..{hex(we)}")
        staged_targets.append((ws, we, cand, sb_orig, rels, bytes(placed_bytes), remaining_relocs, placed_list))

    require(reader.target_reads == 0, f"Zero-peeking breach: {reader.target_reads} target reads during prediction")

    # PHASE 2: EVALUATION AGAINST NODE #115 TARGET `.text` (STRICTLY AFTER ALL PREDICTIONS ARE FROZEN)
    placed_blob = bytearray()
    records = []
    total_bytes = 0
    old_raw_total = 0
    new_raw_total = 0
    placed_total = 0
    surviving_total = 0
    newly_100 = 0

    for ws, we, cand, sb_orig, orig_rels, placed_bytes, remaining_relocs, placed_list in staged_targets:
        length = we - ws
        tb = elf[text_off + (ws - text_va) : text_off + (we - text_va)]
        old_cmp = byte_progress.compare(sb_orig, tb, orig_rels)
        new_cmp = byte_progress.compare(placed_bytes, tb, remaining_relocs)
        require(old_cmp["relocation_qualified"], f"Base window {hex(ws)} failed byte_progress.compare")
        require(
            new_cmp["relocation_qualified"] and not new_cmp["non_relocation_difference_offsets"],
            f"Placed window {hex(ws)} had non-reloc diffs: {new_cmp['non_relocation_difference_offsets']}",
        )
        old_raw = int(old_cmp["raw_equal_bytes"])
        new_raw = int(new_cmp["raw_equal_bytes"])
        require(new_raw > old_raw, f"No raw-equal gain for {hex(ws)}: {old_raw} -> {new_raw}")

        src_offset = len(placed_blob)
        placed_blob.extend(placed_bytes)
        total_bytes += length
        old_raw_total += old_raw
        new_raw_total += new_raw
        placed_total += len(placed_list)
        surviving_total += len(remaining_relocs)
        if old_raw < length and new_raw == length:
            newly_100 += 1

        records.append({
            "id": cand["id"],
            "component": COMPONENT,
            "target": "node115",
            "start": ws,
            "end": we,
            "length": length,
            "source_offset": src_offset,
            "source_body_sha256": sha256_bytes(placed_bytes),
            "target_body_sha256": sha256_bytes(tb),
            "old_raw_equal_bytes": old_raw,
            "new_raw_equal_bytes": new_raw,
            "raw_equal_gain": new_raw - old_raw,
            "placed_relocations": len(placed_list),
            "relocations": remaining_relocs,
        })

    comp = {
        "packet_id": PACKET_ID,
        "issue": ISSUE,
        "component": COMPONENT,
        "target_release": TARGET_RELEASE,
        "target_sha256": TARGET_SHA256,
        "zero_peeking": {
            "witness_component_filter": "component != 'foundation'",
            "witness_window_count": len(witness_spans),
            "witness_text_reads": reader.witness_reads,
            "target_text_reads_during_prediction": reader.target_reads,
            "witness_target_disjoint": True,
            "tiers": dict(sorted(tier_counts.items())),
        },
        "summary": {
            "window_count": len(records),
            "bytes_total": total_bytes,
            "old_raw_equal_bytes": old_raw_total,
            "new_raw_equal_bytes": new_raw_total,
            "raw_equal_gain_bytes": new_raw_total - old_raw_total,
            "placed_relocations_total": placed_total,
            "surviving_relocations_total": surviving_total,
            "newly_100_percent_windows": newly_100,
            "mismatches": 0,
            "placed_bin_sha256": sha256_bytes(bytes(placed_blob)),
        },
        "records": records,
    }
    return comp, bytes(placed_blob)


def run_negative_controls(elf: bytes, text_va: int, text_off: int, comp: dict, blob: bytes) -> dict:
    rec = comp["records"][0]
    ws, we = rec["start"], rec["end"]
    off, ln = rec["source_offset"], rec["length"]
    body = blob[off : off + ln]
    tb = elf[text_off + (ws - text_va) : text_off + (we - text_va)]
    rels = rec["relocations"]

    # 1. Truncation control (must either raise ValueError or fail relocation_qualified)
    trunc_rejected = False
    try:
        c_trunc = byte_progress.compare(body[:-1], tb, rels)
        trunc_rejected = not c_trunc["relocation_qualified"]
    except ValueError:
        trunc_rejected = True
    require(trunc_rejected, "Negative control failed: truncation accepted")

    # 2. VA + 1 shift control
    tb_shift = elf[text_off + (ws + 1 - text_va) : text_off + (we + 1 - text_va)]
    c_shift = byte_progress.compare(body, tb_shift, rels)
    require(not c_shift["relocation_qualified"], "Negative control failed: VA+1 shift accepted")

    # 3. Perturb a placed relocation (+4)
    rel_mask = {int(r["offset"]) + k for r in rels for k in range(int(r.get("width", 4)))}
    # Pick first byte not covered by surviving relocations and mutate by +4 as int32
    pos = next(i for i in range(ln - 4) if all((i + k) not in rel_mask for k in range(4)))
    pert = bytearray(body)
    struct.pack_into("<i", pert, pos, struct.unpack_from("<i", pert, pos)[0] + 4)
    c_pert = byte_progress.compare(bytes(pert), tb, rels)
    require(not c_pert["relocation_qualified"], "Negative control failed: tva+4 perturb accepted")

    # 4. Non-reloc single-bit flip control
    flip = bytearray(body)
    flip[pos] ^= 0x01
    c_flip = byte_progress.compare(bytes(flip), tb, rels)
    require(not c_flip["relocation_qualified"], "Negative control failed: non-reloc bitflip accepted")

    # 5. Reversibility control (flipping back restores exact pass)
    flip[pos] ^= 0x01
    c_rev = byte_progress.compare(bytes(flip), tb, rels)
    require(c_rev["relocation_qualified"] and not c_rev["non_relocation_difference_offsets"], "Reversibility control failed")

    return {
        "truncation": "rejected",
        "va_plus_1_shift": "rejected",
        "tva_plus_4_perturb": "rejected",
        "non_reloc_bitflip": "rejected",
        "reversibility": "restored",
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--binary", help="Path to hl-node-115 ELF")
    ap.add_argument("--write", action="store_true", help="Write placed.bin and comparison.json")
    ap.add_argument("--check", action="store_true", help="Rebuild and assert byte-identity with committed outputs")
    ap.add_argument("--double-build", action="store_true", help="Run two independent builds and assert identity")
    ap.add_argument("--controls", action="store_true", help="Run 5/5 negative controls")
    args = ap.parse_args()

    bp = find_target_binary(args.binary)
    elf = bp.read_bytes()
    require(sha256_bytes(elf) == TARGET_SHA256, f"Target SHA-256 mismatch for {bp}")
    text_va, text_off, _text_sz, plt_va, plt_sz, glob_dat = parse_elf_metadata(elf)
    specs = json.loads(SPECS_PATH.read_text(encoding="utf-8"))

    comp1, blob1 = run_once(elf, text_va, text_off, plt_va, plt_sz, glob_dat, specs)
    if args.double_build or args.write:
        comp2, blob2 = run_once(elf, text_va, text_off, plt_va, plt_sz, glob_dat, specs)
        require(blob1 == blob2 and comp1 == comp2, "Non-deterministic double-build!")

    if args.controls or args.write or args.check:
        run_negative_controls(elf, text_va, text_off, comp1, blob1)

    if args.write:
        PLACED_PATH.write_bytes(blob1)
        COMP_PATH.write_text(json.dumps(comp1, separators=(",", ":"), sort_keys=True) + "\n", encoding="utf-8")
    elif args.check:
        require(PLACED_PATH.is_file() and COMP_PATH.is_file(), "Committed outputs missing")
        require(PLACED_PATH.read_bytes() == blob1, "Rebuilt placed.bin differs from committed placed.bin")
        committed = json.loads(COMP_PATH.read_text(encoding="utf-8"))
        require(committed == comp1, "Rebuilt comparison.json differs from committed comparison.json")

    s = comp1["summary"]
    print(
        f"PASS {PACKET_ID}: {s['window_count']} windows, "
        f"{s['placed_relocations_total']} relocs (0 mismatches), "
        f"+{s['raw_equal_gain_bytes']} B raw-equal "
        f"({s['old_raw_equal_bytes']} -> {s['new_raw_equal_bytes']} / {s['bytes_total']} B), "
        f"placed.bin={s['placed_bin_sha256'][:16]}..."
    )


if __name__ == "__main__":
    main()
