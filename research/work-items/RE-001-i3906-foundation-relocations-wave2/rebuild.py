#!/usr/bin/env python3
"""Zero-peeking relocation placement Wave 2 for node #115 `foundation` first-party windows (Refs #3906).

Independently resolves PC32 (`R_X86_64_PC32`), PLT32 (`R_X86_64_PLT32`),
GOTPCREL (`R_X86_64_GOTPCREL`), and relaxed TLS GOTTPOFF (`R_X86_64_GOTTPOFF`
`gottpoff-ie-le`) displacements across previously unplaced first-party `foundation`
byte-windows (strictly disjoint from `RE-001-i3906-foundation-relocations` and
`RE-012-node115-listen-bind`):

  1. `tlto_exact` / `tlto_norm`: Independently published
     `RE-002-node115-thinlto-external-slots-link/bindings.json` bindings (exact and
     unique crate-hash-normalized external symbols; never stripping `.llvm.<id>`).
  2. `lsr_exact` / `lsr_norm`: Independently published
     `RE-001-node115-lock-scope-references/comparison.json` held-out anchor bindings
     for monomorphic runtime/TLS symbols (`HELD`, `WORKER_THREAD_STATE`, `Timespec::now`,
     `panic_already_borrowed`, `panic_access_error`, `occurrence`, allocator/libc GOTs).
  3. `rodata_unique_hex` / `rodata_unique_utf8` / `rodata_unique_const8`: Pure ELF
     `.rodata` unique literal and 8-byte-aligned IEEE-754 `f64` constant lookups
     (`count == 1` across `.rodata`).
  4. `panic_loc_unique`: Pure ELF `.data.rel.ro` + `.rela.dyn` `R_X86_64_RELATIVE`
     unique `core::panic::Location` `(file, line, col)` lookup (`count == 1`).
  5. `cgu_band_heldout_anchor`: Strictly held-out anchor window #0 per multi-window
     `(packet, cgu_band)` in `BAND_ANCHOR_PKTS` (`lock-snapshot`, `lock-owned`,
     `lock-results`, `lock-shared`, `lock-info`, `lock-release`, `lu-boxed-spawn`),
     transferring only monomorphic `.Lanon.*` / `lubin` constants to distinct sibling
     windows in the same CGU band (an anchor window is never predicted from itself).

Every predicted destination vector is frozen before Phase 3 evaluates against target
`foundation` `.text` bytes. Pinning `inputs.json` keeps deterministic rebuild invariant
under future external promotions in `research/byte-windows.json`.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
PACKET_REL = "research/work-items/RE-001-i3906-foundation-relocations-wave2"

BAND_ANCHOR_PKTS = {
    "RE-001-node115-foundation-lock-snapshot",
    "RE-001-node115-foundation-lock-owned",
    "RE-001-node115-foundation-lock-results",
    "RE-001-node115-foundation-lock-shared",
    "RE-001-node115-foundation-lock-info",
    "RE-001-node115-foundation-lock-release",
    "RE-001-node115-lu-boxed-spawn",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def norm_ext_sym(s: str) -> str:
    if not s or "$LT$" in s or "Lanon" in s:
        return ""
    if ".llvm." in s and "Timespec3now" not in s:
        return ""
    s = re.sub(r"Cs[A-Za-z0-9]+_", "Cs_", s)
    s = re.sub(r"17h[0-9a-f]{16}E(\.llvm\.\d+)?$", "E", s)
    s = re.sub(r"\.llvm\.\d+$", "", s)
    return s


def band_of(w: dict) -> int:
    return int(w["start"]) >> 22


def allow_band_anchor_sym(pkt: str, sym: str) -> bool:
    if not sym:
        return False
    if any(
        bad in sym
        for bad in (
            "driver",
            "drop_in_place",
            "LimitedDisplay",
            "Pop$LT$F$GT$",
            ".llvm.",
            "Vec$LT$T$GT$",
            "BTreeMap",
            "VecDeque",
        )
    ):
        return False
    if sym in ("anon", ".Lanon", ".rodata..Lanon", "ARGUMENTS"):
        return False
    if pkt == "RE-001-node115-lu-boxed-spawn":
        return True
    return "Lanon." in sym


def resolve_json_ref(root: Path, cache: dict[str, object], ref: dict):
    p = ref["path"]
    if p not in cache:
        cache[p] = json.loads((root / p).read_text(encoding="utf-8"))
    obj = cache[p]
    for k in ref["pointer"]:
        obj = obj[k]
    return obj


def load_source_bytes(root: Path, bcache: dict[str, bytes], w: dict) -> bytes:
    src = w["source"]
    p = src["path"]
    if p not in bcache:
        if src.get("encoding") == "hex":
            bcache[p] = bytes.fromhex((root / p).read_text(encoding="utf-8"))
        else:
            bcache[p] = (root / p).read_bytes()
    raw = bcache[p]
    off = src.get("offset", 0)
    return raw[off : off + (w["end"] - w["start"])]


def parse_relative_table(blob: bytes, secs: dict[str, dict]) -> dict[int, int]:
    rela = secs[".rela.dyn"]
    rel_map: dict[int, int] = {}
    for off in range(rela["offset"], rela["offset"] + rela["size"], 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", blob, off)
        if (r_info & 0xFFFFFFFF) == 8:
            rel_map[r_offset] = r_addend
    return rel_map


def build_panic_location_index(blob: bytes, secs: dict[str, dict], rel_map: dict[int, int]) -> dict[tuple[str, int, int], set[int]]:
    ro = secs[".rodata"]
    ro_va, ro_off, ro_sz = ro["address"], ro["offset"], ro["size"]
    rodata = blob[ro_off : ro_off + ro_sz]
    dr = secs[".data.rel.ro"]
    dr_va, dr_off, dr_sz = dr["address"], dr["offset"], dr["size"]
    dr_data = blob[dr_off : dr_off + dr_sz]

    loc_index: dict[tuple[str, int, int], set[int]] = defaultdict(set)
    for slot_va, ptr_va in rel_map.items():
        if dr_va <= slot_va <= dr_va + dr_sz - 24 and ro_va <= ptr_va < ro_va + ro_sz:
            rel_off = slot_va - dr_va
            flen, line, col = struct.unpack_from("<QII", dr_data, rel_off + 8)
            if 1 <= flen <= 256 and 1 <= line <= 100_000 and 1 <= col <= 500:
                ro_pos = ptr_va - ro_va
                if ro_pos + flen <= ro_sz:
                    raw_s = rodata[ro_pos : ro_pos + flen]
                    if all(32 <= b < 127 for b in raw_s):
                        s = raw_s.decode("ascii")
                        if ".rs" in s:
                            loc_index[(s, line, col)].add(slot_va)
                            if "/library/" in s:
                                tail = s.split("/library/", 1)[1]
                                loc_index[(tail, line, col)].add(slot_va)
                                loc_index[("library/" + tail, line, col)].add(slot_va)
    return loc_index


def apply_relocation(buf: bytearray, w_start: int, r: dict, dest: int) -> None:
    off = r["offset"]
    kind = r["kind"]
    add = r.get("addend", -4)
    if buf[off : off + 4] != b"\x00\x00\x00\x00":
        raise RuntimeError(f"Non-zero unlinked relocation slot at +{off}")
    if kind == 22:
        if r.get("relaxation") != "gottpoff-ie-le" or off < 3:
            raise RuntimeError(f"Unsupported kind 22 relocation at +{off}: {r}")
        rex, op, modrm = buf[off - 3 : off]
        if rex not in (0x48, 0x4C) or op != 0x8B or (modrm & 0xC7) != 0x05:
            raise RuntimeError(f"Unexpected GOTTPOFF prefix at +{off}: {buf[off-3:off].hex()}")
        reg = (modrm >> 3) & 7
        exp_rex = 0x48 if rex == 0x48 else 0x49
        buf[off - 3 : off] = bytes((exp_rex, 0xC7, 0xC0 | reg))
        buf[off : off + 4] = struct.pack("<i", dest)
    else:
        disp = dest + add - (w_start + off)
        buf[off : off + 4] = struct.pack("<i", disp)


def reverse_relocation(buf: bytearray, r: dict) -> None:
    off = r["offset"]
    kind = r["kind"]
    if kind == 22:
        rex, op, modrm = buf[off - 3 : off]
        if rex not in (0x48, 0x49) or op != 0xC7 or (modrm & 0xF8) != 0xC0:
            raise RuntimeError(f"Unexpected relaxed GOTTPOFF prefix at +{off}")
        reg = modrm & 7
        orig_rex = 0x48 if rex == 0x48 else 0x4C
        buf[off - 3 : off] = bytes((orig_rex, 0x8B, (reg << 3) | 0x05))
    buf[off : off + 4] = b"\x00\x00\x00\x00"


def run_placement(root: Path):
    blob = (root / TARGET_REL).read_bytes()
    if len(blob) != TARGET_SIZE or sha256_bytes(blob) != TARGET_SHA256:
        raise RuntimeError("Target binary digest/size mismatch")

    secs = {s["name"]: s for s in sections(blob)}
    text = secs[".text"]
    t_delta = text["offset"] - text["address"]
    ro = secs[".rodata"]
    ro_va, ro_off, ro_sz = ro["address"], ro["offset"], ro["size"]
    rodata = blob[ro_off : ro_off + ro_sz]

    rel_map = parse_relative_table(blob, secs)
    loc_index = build_panic_location_index(blob, secs, rel_map)

    # Phase 1: Independent external bindings (tlto + lsr) and held-out CGU-band anchors
    tlto = json.loads(
        (root / "research/work-items/RE-002-node115-thinlto-external-slots-link/bindings.json").read_text(
            encoding="utf-8"
        )
    )
    tlto_exact: dict[tuple[int, str], int] = {(int(k), sym): int(va) for k, sym, va in tlto["bindings"]}
    for sym, info in tlto.get("outside", {}).items():
        tlto_exact.setdefault((4, sym), int(info["va"]))
    for sym, info in tlto.get("sysroot", {}).items():
        tlto_exact.setdefault((4, sym), int(info["va"]))
    for sym, va in tlto.get("allocator", {}).items():
        tlto_exact.setdefault((4, sym), int(va))
    tlto_norm_b: dict[tuple[int, str], set[int]] = defaultdict(set)
    for (k, sym), va in tlto_exact.items():
        ns = norm_ext_sym(sym)
        if ns:
            tlto_norm_b[(k, ns)].add(va)
    tlto_norm = {k: next(iter(v)) for k, v in tlto_norm_b.items() if len(v) == 1}

    lsr = json.loads(
        (root / "research/work-items/RE-001-node115-lock-scope-references/comparison.json").read_text(
            encoding="utf-8"
        )
    )
    lsr_exact: dict[tuple[int, str], int] = {}
    lsr_norm_b: dict[tuple[int, str], set[int]] = defaultdict(set)
    for k, sym, va in lsr.get("bindings", []):
        if (
            "LimitedDisplay" in sym
            or "Pop$LT$F$GT$" in sym
            or sym in ("collector", "_ZN6driver4work17ha020d046ba336bd8E")
            or "Lanon" in sym
        ):
            continue
        if ".llvm." in sym and "Timespec3now" not in sym:
            continue
        lsr_exact[(int(k), sym)] = int(va)
        ns = norm_ext_sym(sym)
        if ns:
            lsr_norm_b[(int(k), ns)].add(int(va))
    lsr_norm = {k: next(iter(v)) for k, v in lsr_norm_b.items() if len(v) == 1}

    inputs_doc = json.loads((PACKET_DIR / "inputs.json").read_text(encoding="utf-8"))
    windows = list(inputs_doc["windows"])
    windows.sort(key=lambda w: w["start"])

    rcache: dict[str, object] = {}
    bcache: dict[str, bytes] = {}

    by_pkt: dict[str, list[tuple[dict, bytes, list[dict], dict[int, dict]]]] = defaultdict(list)
    for w in windows:
        src = load_source_bytes(root, bcache, w)
        rels = list(resolve_json_ref(root, rcache, w["relocations"]))
        ev_ptr = w["relocations"]["pointer"][:-1]
        rec = resolve_json_ref(root, rcache, {"path": w["relocations"]["path"], "pointer": ev_ptr})
        binds: dict[int, dict] = {}
        if isinstance(rec, dict) and isinstance(rec.get("bindings"), list):
            for b in rec["bindings"]:
                if isinstance(b, dict) and "offset" in b:
                    binds[b["offset"]] = b
        pkt = w["evidence"].split("/")[-2]
        by_pkt[pkt].append((w, src, rels, binds))

    # Extract strictly held-out anchor window #0 per (packet, band) in BAND_ANCHOR_PKTS
    band_anchors: dict[tuple[str, int], dict[tuple[int, str], int]] = {}
    band_anchor_ids: set[str] = set()
    anchor_manifest: list[dict] = []

    for pkt in sorted(BAND_ANCHOR_PKTS):
        items = by_pkt.get(pkt, [])
        by_band: dict[int, list] = defaultdict(list)
        for it in items:
            by_band[band_of(it[0])].append(it)
        for b_id, b_items in sorted(by_band.items()):
            b_items.sort(key=lambda x: x[0]["start"])
            if len(b_items) < 2:
                continue
            w0, _src0, rel0, b0 = b_items[0]
            band_anchor_ids.add(w0["id"])
            ab: dict[tuple[int, str], set[int]] = defaultdict(set)
            for r in rel0:
                off = r["offset"]
                kind = r["kind"]
                add = r.get("addend", -4)
                sym = r.get("symbol") or b0.get(off, {}).get("symbol") or ""
                if allow_band_anchor_sym(pkt, sym):
                    disp = struct.unpack_from("<i", blob, w0["start"] + off + t_delta)[0]
                    dst = disp if kind == 22 else (w0["start"] + off) + disp - add
                    ab[(kind, sym)].add(dst)
            amap = {k: next(iter(v)) for k, v in ab.items() if len(v) == 1}
            band_anchors[(pkt, b_id)] = amap
            anchor_manifest.append(
                {
                    "packet": pkt,
                    "cgu_band": hex(b_id << 22),
                    "anchor_id": w0["id"],
                    "anchor_start": hex(w0["start"]),
                    "sibling_count": len(b_items) - 1,
                    "derived_symbols": len(amap),
                }
            )

    # Phase 2: Freeze ALL predictions strictly before reading target .text of predicted windows
    frozen_plans: list[tuple[str, dict, bytes, list[dict], dict[int, tuple[int, str]]]] = []
    for pkt in sorted(by_pkt):
        for w, src, rels, binds in sorted(by_pkt[pkt], key=lambda x: x[0]["start"]):
            b_id = band_of(w)
            preds: dict[int, tuple[int, str]] = {}
            for r in rels:
                off = r["offset"]
                kind = r["kind"]
                b = binds.get(off, {})
                sym = r.get("symbol") or b.get("symbol") or ""
                ns = norm_ext_sym(sym)
                pred = None
                rule = None

                if (kind, sym) in tlto_exact:
                    pred, rule = tlto_exact[(kind, sym)], "tlto_exact"
                if pred is None and ns and (kind, ns) in tlto_norm:
                    pred, rule = tlto_norm[(kind, ns)], "tlto_norm"
                # The lsr table was read from this anchor, so it cannot predict it.
                own = w["start"] == lsr["anchor"]
                if pred is None and not own and (kind, sym) in lsr_exact:
                    pred, rule = lsr_exact[(kind, sym)], "lsr_exact"
                if pred is None and not own and ns and (kind, ns) in lsr_norm:
                    pred, rule = lsr_norm[(kind, ns)], "lsr_norm"
                if pred is None and kind == 2 and isinstance(b.get("constant_hex"), str):
                    cb = bytes.fromhex(b["constant_hex"])
                    hits = []
                    pos = rodata.find(cb)
                    while pos != -1:
                        if (ro_va + pos) % 8 == 0:
                            hits.append(ro_va + pos)
                        pos = rodata.find(cb, pos + 1)
                    if len(hits) == 1:
                        pred, rule = hits[0], "rodata_unique_const8"
                if pred is None and kind == 2 and isinstance(b.get("literal"), str):
                    lit_s = b["literal"]
                    cands = []
                    if (
                        len(lit_s) >= 8
                        and len(lit_s) % 2 == 0
                        and all(c in "0123456789abcdefABCDEF" for c in lit_s)
                    ):
                        cands.append(("hex", bytes.fromhex(lit_s)))
                    cands.append(("utf8", lit_s.encode("utf-8")))
                    for tag, cb in cands:
                        if len(cb) >= 4:
                            i1 = rodata.find(cb)
                            if i1 != -1 and rodata.find(cb, i1 + 1) == -1:
                                pred, rule = ro_va + i1, "rodata_unique_" + tag
                                break
                if pred is None and kind == 2 and isinstance(b.get("location"), list) and len(b["location"]) == 3:
                    key = (b["location"][0], int(b["location"][1]), int(b["location"][2]))
                    locs = sorted(loc_index.get(key, set()))
                    if len(locs) == 1:
                        pred, rule = locs[0], "panic_loc_unique"
                if pred is None and w["id"] not in band_anchor_ids and (kind, sym) in band_anchors.get((pkt, b_id), {}):
                    pred, rule = band_anchors[(pkt, b_id)][(kind, sym)], "cgu_band_heldout_anchor"

                if pred is not None:
                    preds[off] = (pred, rule)
            frozen_plans.append((pkt, w, src, rels, preds))

    # Phase 3: Evaluate frozen predictions against target foundation .text + full negative controls
    placed_buf = bytearray()
    rejected_buf = bytearray()
    records = []
    rule_counts: Counter[str] = Counter()
    stats: Counter[str] = Counter()

    for pkt, w, src, rels, preds in frozen_plans:
        stats["candidate_windows"] += 1
        if not preds:
            stats["skipped_windows"] += 1
            continue

        s_va, e_va = w["start"], w["end"]
        length = e_va - s_va
        tbytes = blob[s_va + t_delta : e_va + t_delta]
        cmp_before = bp.compare(src, tbytes, rels)

        placed = bytearray(src)
        surviving = []
        placed_detail = []
        mismatches = 0

        for r in rels:
            off = r["offset"]
            if off in preds:
                dest, rule = preds[off]
                apply_relocation(placed, s_va, r, dest)
                actual_disp = struct.unpack_from("<i", tbytes, off)[0]
                pred_disp = struct.unpack_from("<i", placed, off)[0]
                if pred_disp != actual_disp:
                    mismatches += 1
                else:
                    rule_counts[rule] += 1
                placed_detail.append(
                    {
                        "offset": off,
                        "kind": r["kind"],
                        "addend": r.get("addend", -4),
                        "destination": hex(dest),
                        "rule": rule,
                    }
                )
            else:
                surviving.append(r)

        stats["prediction_mismatches"] += mismatches
        placed_bytes = bytes(placed)

        cmp_after = bp.compare(placed_bytes, tbytes, surviving)
        if not cmp_after["relocation_qualified"]:
            raise RuntimeError(f"Window {w['id']} failed relocation_qualified after placement: {cmp_after}")

        # Negative Control 1: Exact reversibility to prior unlinked compiler bytes
        rev = bytearray(placed_bytes)
        for r in rels:
            if r["offset"] in preds:
                reverse_relocation(rev, r)
        if bytes(rev) != src or sha256_bytes(bytes(rev)) != w["source"]["body_sha256"]:
            raise RuntimeError(f"Reversibility control failed for {w['id']}")
        stats["ctrl_reversibility_ok"] += 1

        # Negative Control 2: +8-byte shift on EVERY placed relocation must fail comparison
        for item in placed_detail:
            bad = bytearray(placed_bytes)
            p = item["offset"]
            bad_disp = struct.unpack_from("<i", bad, p)[0] + 8
            bad[p : p + 4] = struct.pack("<i", bad_disp)
            if bp.compare(bytes(bad), tbytes, surviving)["relocation_qualified"]:
                raise RuntimeError(f"+8B shift control unexpectedly passed for {w['id']} @{p}")
            stats["ctrl_shift8_rejected"] += 1

        # Negative Control 3: 1-bit flip on a non-relocation byte must fail comparison
        surv_mask = set()
        for r in surviving:
            surv_mask.update(range(r["offset"], r["offset"] + r.get("width", 4)))
            if r.get("kind") == 22:
                surv_mask.update(range(r["offset"] - 3, r["offset"]))
        flip_pos = next(i for i in range(length) if i not in surv_mask)
        bad_flip = bytearray(placed_bytes)
        bad_flip[flip_pos] ^= 1
        if bp.compare(bytes(bad_flip), tbytes, surviving)["relocation_qualified"]:
            raise RuntimeError(f"1-bit flip control unexpectedly passed for {w['id']} @{flip_pos}")
        stats["ctrl_bitflip_rejected"] += 1

        placed_off = len(placed_buf)
        placed_buf.extend(placed_bytes)
        rejected_buf.extend(bad_flip)

        stats["upgraded_windows"] += 1
        stats["upgraded_bytes"] += length
        stats["placed_relocations"] += len(placed_detail)
        stats["surviving_relocations"] += len(surviving)
        stats["raw_equal_bytes_before"] += cmp_before["raw_equal_bytes"]
        stats["raw_equal_bytes_after"] += cmp_after["raw_equal_bytes"]
        if cmp_after["raw_equal"]:
            stats["newly_raw_equal_windows"] += 1
            stats["newly_raw_equal_bytes"] += length

        records.append(
            {
                "id": w["id"],
                "packet": pkt,
                "start": s_va,
                "end": e_va,
                "bytes": length,
                "placed_offset": placed_off,
                "source_offset": placed_off,
                "source_body_sha256": sha256_bytes(placed_bytes),
                "prior_source_body_sha256": w["source"]["body_sha256"],
                "target_body_sha256": w["target_body_sha256"],
                "raw_equal_bytes_before": cmp_before["raw_equal_bytes"],
                "raw_equal_bytes_after": cmp_after["raw_equal_bytes"],
                "raw_equal_gain_bytes": cmp_after["raw_equal_bytes"] - cmp_before["raw_equal_bytes"],
                "raw_equal": cmp_after["raw_equal"],
                "relocation_qualified": cmp_after["relocation_qualified"],
                "placed_count": len(placed_detail),
                "surviving_count": len(surviving),
                "placed": placed_detail,
                "relocations": surviving,
            }
        )

    comparison = {
        "schema_version": 1,
        "issue": 3906,
        "component": "foundation",
        "target": {
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
            "size": TARGET_SIZE,
        },
        "anchors": anchor_manifest,
        "summary": {
            "candidate_windows": stats["candidate_windows"],
            "upgraded_windows": stats["upgraded_windows"],
            "skipped_windows": stats["skipped_windows"],
            "newly_raw_equal_windows": stats["newly_raw_equal_windows"],
            "newly_raw_equal_bytes": stats["newly_raw_equal_bytes"],
            "upgraded_bytes": stats["upgraded_bytes"],
            "placed_relocations": stats["placed_relocations"],
            "surviving_relocations": stats["surviving_relocations"],
            "prediction_mismatches": stats["prediction_mismatches"],
            "raw_equal_bytes_before": stats["raw_equal_bytes_before"],
            "raw_equal_bytes_after": stats["raw_equal_bytes_after"],
            "raw_equal_gain_bytes": stats["raw_equal_bytes_after"] - stats["raw_equal_bytes_before"],
            "rule_counts": dict(sorted(rule_counts.items())),
            "controls": {
                "reversibility_ok": stats["ctrl_reversibility_ok"],
                "shift8_rejected": stats["ctrl_shift8_rejected"],
                "bitflip_rejected": stats["ctrl_bitflip_rejected"],
            },
        },
        "records": records,
    }
    return bytes(placed_buf), bytes(rejected_buf), comparison


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Write placed.bin, rejected.bin, comparison.json")
    args = ap.parse_args()

    placed_raw, rejected_raw, comparison = run_placement(REPO_ROOT)
    s = comparison["summary"]
    if s["prediction_mismatches"] != 0:
        raise RuntimeError(f"Non-zero prediction mismatches: {s['prediction_mismatches']}")

    if args.write:
        (PACKET_DIR / "placed.bin").write_bytes(placed_raw)
        (PACKET_DIR / "rejected.bin").write_bytes(rejected_raw)
        (PACKET_DIR / "comparison.json").write_text(json.dumps(comparison, indent=2) + "\n", encoding="utf-8")

    print(
        f"PASS: {s['upgraded_windows']}/{s['candidate_windows']} foundation windows upgraded "
        f"({s['upgraded_bytes']} B; {s['placed_relocations']} relocs placed, "
        f"{s['surviving_relocations']} surviving, {s['prediction_mismatches']} mismatches, "
        f"+{s['raw_equal_gain_bytes']} raw-equal B -> {s['raw_equal_bytes_after']}/{s['upgraded_bytes']} B; "
        f"controls: {s['controls']['shift8_rejected']} +8B shifts, "
        f"{s['controls']['bitflip_rejected']} 1-bit flips, "
        f"{s['controls']['reversibility_ok']} reversals)"
    )
    print("Rule breakdown:", s["rule_counts"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
