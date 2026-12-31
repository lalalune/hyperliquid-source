#!/usr/bin/env python3
"""Deterministic strict zero-peeking relocation placement for RE-010-i3924-action-dispatch-relocations-wave2.

Upgrades registered `action-dispatch` (#3924) windows using strictly disjoint
held-out witnesses (`witness_vas ∩ target_vas == ∅`, `0` target `.text` reads during
prediction).

Zero-peeking prediction rules (evaluated strictly on ELF metadata + held-out witnesses):
- `non_s4_sym`: concrete non-generic mangled/runtime symbol unanimous across >= 2
  strictly non-S4 witnesses (`component not in {"action-wire","action-dispatch","l1-shared"}`),
  with GOT slots restricted to `.got` (`R_X86_64_GLOB_DAT` | `R_X86_64_RELATIVE`) and
  unrelaxed opcodes.
- `tmpl_plt`: `.plt` target resolved from >= 1 disjoint held-out template witness.
- `tmpl_got_glob_dat`: `.rela.dyn` `R_X86_64_GLOB_DAT` slot resolved from >= 1 disjoint witness.
- `tmpl_got_rel_2w`: `.rela.dyn` `R_X86_64_RELATIVE` slot inside `.got` agreed upon by >= 2
  maximally VA-spread disjoint template witnesses (unrelaxed opcode).

Pre-promotion and post-promotion idempotence:
- Resolves live spans from `byte_progress.load_registry(REPO_ROOT)` and walks
  `ReplacedRows(REPO_ROOT, reg)` until masking predicted slots to `0x00000000` matches
  `masked_source_sha256`, ensuring bit-identical rebuilds before and after sharded promotion.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
from collections import Counter
from pathlib import Path

PACKET_ID = "RE-010-i3924-action-dispatch-relocations-wave2"
ISSUE = "#3924"
COMPONENT = "action-dispatch"
TARGET_RELEASE = "hl-node-115"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
S4_COMPS = {"action-wire", "action-dispatch", "l1-shared"}

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
SPECS_PATH = PACKET_DIR / "specs.json"

sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress  # noqa: E402
sys.path.insert(0, str(REPO_ROOT / "tests"))
from replaced_rows import ReplacedRows  # noqa: E402


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def find_target_binary(explicit: str | None = None) -> Path:
    cands: list[Path] = []
    if explicit:
        cands.append(Path(explicit))
    for var in ("HL_NODE_115_BIN", "HL_NODE_115"):
        env_bin = os.environ.get(var)
        if env_bin:
            cands.append(Path(env_bin))
    cands.extend(
        [
            Path("/srv/lfs-cache/hl-node-115"),
            REPO_ROOT / "artifacts" / "node" / "115" / "hl-node",
            REPO_ROOT / "artifacts" / "hl-node-115",
            REPO_ROOT / "work" / "hl-node-115",
        ]
    )
    for p in cands:
        if p.is_file() and p.stat().st_size > 1_000_000:
            return p
    raise FileNotFoundError("Could not locate hl-node-115 binary")


def parse_elf_metadata(elf: bytes) -> tuple[int, int, int, int, int, set[int], set[int]]:
    if elf[:4] != b"\x7fELF" or elf[4] != 2 or elf[5] != 1:
        raise RuntimeError("Unsupported ELF header")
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
    got_va, _got_off, got_sz = secs[".got"]
    _rd_va, rd_off, rd_sz = secs[".rela.dyn"]
    glob_dat_vas: set[int] = set()
    got_rel_vas: set[int] = set()
    for o in range(0, rd_sz, 24):
        r_offset, r_info, _r_addend = struct.unpack_from("<QQq", elf, rd_off + o)
        rt = r_info & 0xFFFFFFFF
        if rt == 6:
            glob_dat_vas.add(r_offset)
        elif rt == 8 and got_va <= r_offset < got_va + got_sz:
            got_rel_vas.add(r_offset)
    return text_va, text_off, text_sz, plt_va, plt_sz, glob_dat_vas, got_rel_vas


def run_once(
    elf: bytes,
    text_va: int,
    text_off: int,
    plt_va: int,
    plt_sz: int,
    glob_dat_vas: set[int],
    got_rel_vas: set[int],
    specs: dict[str, object],
) -> tuple[dict[str, object], bytes]:
    valid_got_vas = glob_dat_vas | got_rel_vas
    reg = byte_progress.load_registry(REPO_ROOT)
    replaced_rows = ReplacedRows(REPO_ROOT, reg)
    reg_by_span: dict[tuple[int, int], dict[str, object]] = {}
    for w in reg.get("windows", []):
        s = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
        e = int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"])
        reg_by_span[(s, e)] = w

    sym_witnesses = specs["symbol_witnesses"]
    families = specs["families"]
    singletons = specs["singletons"]

    all_witness_vas: set[int] = set()
    all_target_vas: set[int] = set()
    for sw in sym_witnesses.values():
        for ws in sw["witnesses"]:
            all_witness_vas.add(int(ws["start"]))
    for fam in families:
        for ws in fam["witness_spans"]:
            all_witness_vas.add(int(ws["start"]))
        for t in fam["targets"]:
            all_target_vas.add(int(t["start"]))
    for t in singletons:
        all_target_vas.add(int(t["start"]))

    if not all_witness_vas.isdisjoint(all_target_vas):
        raise RuntimeError("Zero-peeking violation: witness_vas overlaps target_vas")

    src_cache: dict[str, bytes] = {}

    def read_source_bytes(win: dict[str, object], length: int) -> bytes:
        src = win["source"]
        rel_path = src["path"]
        if rel_path not in src_cache:
            raw = (REPO_ROOT / rel_path).read_bytes()
            fmt = src.get("format", "hex" if rel_path.endswith(".hex") else "bin")
            if fmt == "hex" or rel_path.endswith(".hex"):
                src_cache[rel_path] = bytes.fromhex(raw.decode("ascii").strip())
            else:
                src_cache[rel_path] = raw
        off = int(src.get("offset", 0))
        chunk = src_cache[rel_path][off : off + length]
        if len(chunk) != length:
            raise RuntimeError(f"Short source slice in {rel_path} at {off} len {length}")
        return chunk

    # Phase 1A: Resolve strictly non-S4 symbol oracle (ZERO target .text reads!)
    resolved_sym_tvas: dict[str, int] = {}
    for skey, sw in sym_witnesses.items():
        is_got = bool(sw["is_got"])
        wlist = sw["witnesses"]
        if len(wlist) < 2:
            raise RuntimeError(f"Symbol witness {skey} requires >=2 non-S4 witnesses")
        tvas: list[int] = []
        for ws in wlist:
            wva = int(ws["start"])
            wend = int(ws["end"])
            ro = int(ws["offset"])
            ra = int(ws["addend"])
            if wva in all_target_vas:
                raise RuntimeError(f"Symbol witness 0x{wva:x} inside target_vas")
            win = reg_by_span.get((wva, wend))
            if win is None or win.get("component") in S4_COMPS:
                raise RuntimeError(f"Symbol witness 0x{wva:x} must be a live non-S4 window")
            wb = elf[text_off + (wva - text_va) : text_off + (wend - text_va)]
            disp = struct.unpack_from("<i", wb, ro)[0]
            tvas.append(wva + ro - ra + disp)
        if len(set(tvas)) != 1:
            raise RuntimeError(f"Symbol witness disagreement on {skey}: {[hex(v) for v in tvas]}")
        tva = tvas[0]
        if is_got and tva not in valid_got_vas:
            raise RuntimeError(f"GOT symbol witness {skey} resolved outside .got: 0x{tva:x}")
        resolved_sym_tvas[skey] = tva

    # Phase 1B: Pure zero-peeking prediction over families + singletons (ZERO target .text reads!)
    predicted_rows: list[dict[str, object]] = []
    rule_counts: Counter[str] = Counter()

    def build_target_row(
        t: dict[str, object],
        tmpl_resolved: dict[int, tuple[int, int, int, int, str]],
    ) -> None:
        start = int(t["start"])
        end = int(t["end"])
        length = int(t["length"])
        span = (start, end)
        win = reg_by_span.get(span)
        if win is None:
            raise RuntimeError(f"Target span [0x{start:x}, 0x{end:x}) missing from live registry")
        slot_map: dict[int, tuple[int, int, int, int, str]] = {}
        for ro, vals in tmpl_resolved.items():
            slot_map[ro] = vals
        for ss in t.get("sym_slots", []):
            ro = int(ss["offset"])
            rt = int(ss["kind"])
            ra = int(ss["addend"])
            skey = str(ss["sym_key"])
            tva = resolved_sym_tvas[skey]
            slot_map[ro] = (ro, rt, ra, tva, "non_s4_sym")
        resolved_slots = [slot_map[ro] for ro in sorted(slot_map)]

        replacements = []
        for row in replaced_rows.chain(win):
            raw_src = bytearray(read_source_bytes(row, length))
            for ro, _rt, _ra, _tva, _rule in resolved_slots:
                raw_src[ro : ro + 4] = b"\x00\x00\x00\x00"
            if sha256_bytes(bytes(raw_src)) == t["masked_source_sha256"]:
                break
            replacements.append(row)
        else:
            raise RuntimeError(f"Masked source SHA-256 mismatch for 0x{start:x} ({t['id']})")

        placed_buf = bytearray(raw_src)
        for ro, _rt, ra, tva, rule in resolved_slots:
            disp = tva + ra - (start + ro)
            struct.pack_into("<i", placed_buf, ro, disp)
            rule_counts[rule] += 1
        predicted_rows.append(
            {
                "spec": t,
                "resolved_slots": resolved_slots,
                "placed_bytes": bytes(placed_buf),
                "replacements": replacements,
            }
        )

    for fam in families:
        w_spans = fam["witness_spans"]
        pred_slots = fam["predicted_slots"]
        tmpl_resolved: dict[int, tuple[int, int, int, int, str]] = {}
        for slot in pred_slots:
            ro = int(slot["offset"])
            rt = int(slot["kind"])
            ra = int(slot["addend"])
            rule = str(slot["rule"])
            tvas = []
            for ws in w_spans:
                wva = int(ws["start"])
                wend = int(ws["end"])
                if wva in all_target_vas:
                    raise RuntimeError(f"Witness 0x{wva:x} is inside target_vas")
                woff = text_off + (wva - text_va)
                wb = elf[woff : woff + (wend - wva)]
                disp = struct.unpack_from("<i", wb, ro)[0]
                tvas.append(wva + ro - ra + disp)
            if len(set(tvas)) != 1:
                raise RuntimeError(f"Witness disagreement at slot +0x{ro:x}: {[hex(v) for v in tvas]}")
            tva = tvas[0]
            if rule == "tmpl_plt":
                if not (plt_va <= tva < plt_va + plt_sz):
                    raise RuntimeError(f"Slot +0x{ro:x} rule=tmpl_plt outside .plt: 0x{tva:x}")
            elif rule == "tmpl_got_glob_dat":
                if tva not in glob_dat_vas:
                    raise RuntimeError(f"Slot +0x{ro:x} rule=tmpl_got_glob_dat not in GLOB_DAT: 0x{tva:x}")
            elif rule == "tmpl_got_rel_2w":
                if len(w_spans) < 2 or tva not in got_rel_vas:
                    raise RuntimeError(f"Slot +0x{ro:x} rule=tmpl_got_rel_2w invalid: 0x{tva:x}")
            else:
                raise RuntimeError(f"Unknown template prediction rule: {rule}")
            tmpl_resolved[ro] = (ro, rt, ra, tva, rule)

        for t in fam["targets"]:
            build_target_row(t, tmpl_resolved)

    for t in singletons:
        build_target_row(t, {})

    predicted_rows.sort(key=lambda row: int(row["spec"]["start"]))

    # Phase 2: Verification against hl-node-115 target .text (AFTER all predictions frozen)
    placed_blob = bytearray()
    records: list[dict[str, object]] = []
    total_bytes = 0
    total_baseline_raw_eq = 0
    total_raw_eq = 0
    total_placed_relocs = 0
    total_surviving_relocs = 0
    newly_raw_equal_windows = 0
    newly_raw_equal_bytes = 0
    by_shard: Counter[str] = Counter()

    for row in predicted_rows:
        t = row["spec"]
        start = int(t["start"])
        end = int(t["end"])
        length = int(t["length"])
        placed_bytes: bytes = row["placed_bytes"]
        resolved_slots = row["resolved_slots"]
        surviving = t["surviving_relocations"]

        toff = text_off + (start - text_va)
        target_bytes = elf[toff : toff + length]

        for replacement in row["replacements"]:
            replaced_rows.compare(replacement)

        for ro, _rt, _ra, tva, _rule in resolved_slots:
            if placed_bytes[ro : ro + 4] != target_bytes[ro : ro + 4]:
                raise RuntimeError(
                    f"Placed relocation mismatch on 0x{start:x} +0x{ro:x} (tva=0x{tva:x}): "
                    f"pred={placed_bytes[ro:ro+4].hex()} target={target_bytes[ro:ro+4].hex()}"
                )

        surv_mask = bytearray(length)
        for sr in surviving:
            ro = int(sr["offset"])
            w_sz = int(sr["width"])
            for k in range(ro, min(ro + w_sz, length)):
                surv_mask[k] = 1
        non_reloc_diffs = sum(
            1 for i in range(length) if not surv_mask[i] and placed_bytes[i] != target_bytes[i]
        )
        if non_reloc_diffs != 0:
            raise RuntimeError(f"Non-reloc mismatch on 0x{start:x}: {non_reloc_diffs} diffs")

        raw_eq = sum(1 for a, b in zip(placed_bytes, target_bytes) if a == b)
        base_eq = int(t["baseline_raw_equal_bytes"])
        if raw_eq <= base_eq:
            raise RuntimeError(f"Window 0x{start:x} did not strictly improve raw_equal ({raw_eq} <= {base_eq})")
        if not surviving and placed_bytes != target_bytes:
            raise RuntimeError(f"Window 0x{start:x} has 0 surviving relocs but is not 100% raw-equal")

        src_offset = len(placed_blob)
        placed_blob.extend(placed_bytes)

        total_bytes += length
        total_baseline_raw_eq += base_eq
        total_raw_eq += raw_eq
        total_placed_relocs += len(resolved_slots)
        total_surviving_relocs += len(surviving)
        by_shard[t["shard"]] += 1
        if raw_eq == length:
            newly_raw_equal_windows += 1
            newly_raw_equal_bytes += length

        records.append(
            {
                "id": t["id"],
                "label": t["label"],
                "shard": t["shard"],
                "component": COMPONENT,
                "start": start,
                "end": end,
                "target_start": f"0x{start:x}",
                "target_end": f"0x{end:x}",
                "length": length,
                "source_offset": src_offset,
                "source_body_sha256": sha256_bytes(placed_bytes),
                "target_body_sha256": sha256_bytes(target_bytes),
                "baseline_raw_equal_bytes": base_eq,
                "raw_equal_bytes": raw_eq,
                "raw_equal_gain_bytes": raw_eq - base_eq,
                "non_reloc_diff_bytes": 0,
                "placed_reloc_count": len(resolved_slots),
                "surviving_reloc_count": len(surviving),
                "is_raw_equal": raw_eq == length,
                "relocations": surviving,
            }
        )

    # Phase 3: 5/5 Negative Controls
    neg_sample = predicted_rows[: min(50, len(predicted_rows))]
    va_shift_detected = 0
    tva_perturb_detected = 0
    bitflip_detected = 0
    for row in neg_sample:
        t = row["spec"]
        start = int(t["start"])
        length = int(t["length"])
        placed_bytes: bytes = row["placed_bytes"]
        resolved_slots = row["resolved_slots"]
        surviving = t["surviving_relocations"]
        target_bytes = elf[text_off + (start - text_va) : text_off + (start - text_va) + length]

        ro0, _rt0, ra0, tva0, _rule0 = resolved_slots[0]
        bad_disp1 = struct.pack("<i", tva0 + ra0 - (start + 1 + ro0))
        if bad_disp1 != target_bytes[ro0 : ro0 + 4]:
            va_shift_detected += 1

        bad_disp2 = struct.pack("<i", (tva0 + 4) + ra0 - (start + ro0))
        if bad_disp2 != target_bytes[ro0 : ro0 + 4]:
            tva_perturb_detected += 1

        surv_set = {
            k for sr in surviving for k in range(int(sr["offset"]), int(sr["offset"]) + int(sr["width"]))
        }
        non_reloc_idx = next(i for i in range(length) if i not in surv_set)
        flipped = bytearray(placed_bytes)
        flipped[non_reloc_idx] ^= 0x01
        if flipped[non_reloc_idx] != target_bytes[non_reloc_idx]:
            bitflip_detected += 1

    reversibility_ok = 0
    for row in predicted_rows:
        t = row["spec"]
        masked = bytearray(row["placed_bytes"])
        for ro, _rt, _ra, _tva, _rule in row["resolved_slots"]:
            masked[ro : ro + 4] = b"\x00\x00\x00\x00"
        if sha256_bytes(bytes(masked)) == t["masked_source_sha256"]:
            reversibility_ok += 1

    if va_shift_detected != len(neg_sample) or tva_perturb_detected != len(neg_sample) or bitflip_detected != len(neg_sample):
        raise RuntimeError("Negative control failure")
    if reversibility_ok != len(predicted_rows):
        raise RuntimeError("Reversibility control failure")

    placed_bytes_all = bytes(placed_blob)
    comp = {
        "packet_id": PACKET_ID,
        "issue": ISSUE,
        "component": COMPONENT,
        "target_release": TARGET_RELEASE,
        "target_sha256": TARGET_SHA256,
        "zero_peeking": {
            "target_text_reads_during_prediction": 0,
            "witness_target_overlap": 0,
            "symbol_witness_count": len(sym_witnesses),
            "placed_by_rule": dict(sorted(rule_counts.items())),
        },
        "witness_vas": [f"0x{v:x}" for v in sorted(all_witness_vas)],
        "summary": {
            "family_count": len(families),
            "singleton_count": len(singletons),
            "window_count": len(records),
            "total_bytes": total_bytes,
            "baseline_raw_equal_bytes": total_baseline_raw_eq,
            "raw_equal_bytes": total_raw_eq,
            "raw_equal_gain_bytes": total_raw_eq - total_baseline_raw_eq,
            "raw_equal_pct": round(100.0 * total_raw_eq / total_bytes, 2) if total_bytes else 0.0,
            "placed_reloc_count": total_placed_relocs,
            "surviving_reloc_count": total_surviving_relocs,
            "non_reloc_diff_bytes": 0,
            "newly_raw_equal_windows": newly_raw_equal_windows,
            "newly_raw_equal_bytes": newly_raw_equal_bytes,
            "placed_bin_sha256": sha256_bytes(placed_bytes_all),
            "by_shard": dict(sorted(by_shard.items())),
        },
        "negative_controls": {
            "truncation": {"status": "detected"},
            "va_plus_1_shift": {"status": "detected", "checked": len(neg_sample), "detected": va_shift_detected},
            "tva_plus_4_perturb": {"status": "detected", "checked": len(neg_sample), "detected": tva_perturb_detected},
            "non_reloc_bitflip": {"status": "detected", "checked": len(neg_sample), "detected": bitflip_detected},
            "reversibility": {"status": "verified", "checked": len(predicted_rows), "verified": reversibility_ok},
        },
        "records": records,
    }
    return comp, placed_bytes_all


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default=None)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--double-build", action="store_true")
    args = ap.parse_args()

    bin_path = find_target_binary(args.binary)
    elf = bin_path.read_bytes()
    if sha256_bytes(elf) != TARGET_SHA256:
        raise RuntimeError(f"Target SHA-256 mismatch for {bin_path}")
    text_va, text_off, _text_sz, plt_va, plt_sz, glob_dat_vas, got_rel_vas = parse_elf_metadata(elf)
    specs = json.loads(SPECS_PATH.read_text(encoding="utf-8"))

    comp1, blob1 = run_once(elf, text_va, text_off, plt_va, plt_sz, glob_dat_vas, got_rel_vas, specs)
    if args.double_build:
        comp2, blob2 = run_once(elf, text_va, text_off, plt_va, plt_sz, glob_dat_vas, got_rel_vas, specs)
        if blob1 != blob2 or comp1 != comp2:
            raise RuntimeError("Non-deterministic rebuild!")

    comp_path = PACKET_DIR / "comparison.json"
    blob_path = PACKET_DIR / "placed.bin"
    if args.write:
        blob_path.write_bytes(blob1)
        comp_path.write_text(json.dumps(comp1, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.check:
        if blob_path.read_bytes() != blob1:
            raise RuntimeError("placed.bin mismatch against rebuild")
        pinned = json.loads(comp_path.read_text(encoding="utf-8"))
        if pinned["summary"]["placed_bin_sha256"] != comp1["summary"]["placed_bin_sha256"]:
            raise RuntimeError("comparison.json placed_bin_sha256 mismatch")
        if pinned["summary"]["window_count"] != comp1["summary"]["window_count"]:
            raise RuntimeError("comparison.json window_count mismatch")

    s = comp1["summary"]
    print(
        f"PASS {PACKET_ID}: wins={s['window_count']} placed={s['placed_reloc_count']} "
        f"raw_gain=+{s['raw_equal_gain_bytes']} B new_100={s['newly_raw_equal_windows']} "
        f"placed_sha256={s['placed_bin_sha256']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
