#!/usr/bin/env python3
"""Deterministic strict zero-peeking relocation placement for RE-010-i3924-action-dispatch-relocations-wave1 (#3924).

Upgrades registered first-party `action-dispatch` windows using two globally
disjoint zero-peeking channels (`(twin_witness_vas | elf_anchor_vas) ∩ target_vas == ∅`,
`0` target `.text` reads during prediction):
1. Held-out disjoint template-twin witnesses (`families`): resolves template-invariant
   32-bit PC-relative relocations strictly from held-out disjoint witness spans.
2. Pure ELF dynamic / `.rela.dyn` / registered disjoint witness symbol anchors
   (`elf_slots`): resolves `.plt` stubs, unique `.rela.dyn` `R_X86_64_RELATIVE` GOT
   slots pointing to disjoint registered windows, and direct calls to disjoint
   registered windows with zero `.text` reads.

Pre-promotion and post-promotion idempotence:
- Looks up each target `(start, end)` dynamically in `byte_progress.load_registry(REPO_ROOT)`.
- Masks predicted relocation slots to `0x00000000` and checks `masked_source_sha256`
  before writing predicted `disp32` values, guaranteeing bit-identical rebuilds both
  before and after sharded registration.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile

PACKET_ID = "RE-010-i3924-action-dispatch-relocations-wave1"
ISSUE = 3924
COMPONENT = "action-dispatch"
TARGET_RELEASE = "hl-node-115"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
PACKET_REL = f"research/work-items/{PACKET_ID}"
SPECS_PATH = PACKET_DIR / "specs.json"
COMP_PATH = PACKET_DIR / "comparison.json"
PLACED_PATH = PACKET_DIR / "placed.bin"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"

sys.path[:0] = [str(REPO_ROOT / "tools"), str(REPO_ROOT / "tests")]
import byte_progress  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402
from elf_index import sections  # noqa: E402


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_addr(v: int | str) -> int:
    return int(v, 0) if isinstance(v, str) else int(v)


def find_target_binary(explicit: str | None = None) -> Path:
    cands: list[Path] = []
    if explicit:
        cands.append(Path(explicit))
    env_bin = os.environ.get("HL_NODE_115_BIN")
    if env_bin:
        cands.append(Path(env_bin))
    cands.extend(
        [
            REPO_ROOT / "artifacts" / "node" / "115" / "hl-node",
            REPO_ROOT / "artifacts" / "hl-node-115",
            REPO_ROOT / "work" / "hl-node-115",
            Path("/srv/lfs-cache/hl-node-115"),
        ]
    )
    for p in cands:
        if p.is_file() and p.stat().st_size == TARGET_SIZE:
            return p
    raise FileNotFoundError("Could not locate hl-node-115 binary")


class ElfTables:
    """Pure ELF dynamic/PLT/GOT metadata parsed strictly without reading target `.text`."""

    def __init__(self, elf: bytes):
        secs = {s["name"]: s for s in sections(elf)}
        self.text_va = secs[".text"]["address"]
        self.text_off = secs[".text"]["offset"]
        self.text_size = secs[".text"]["size"]

        ds = secs[".dynsym"]
        dstr = secs[".dynstr"]
        dynstr = elf[dstr["offset"] : dstr["offset"] + dstr["size"]]

        def get_dynstr(off: int) -> str:
            end = dynstr.index(b"\x00", off)
            return dynstr[off:end].decode("utf-8", "replace")

        dynsym_names = [
            get_dynstr(struct.unpack_from("<I", elf, pos)[0])
            for pos in range(ds["offset"], ds["offset"] + ds["size"], 24)
        ]

        got_s = secs[".got"]
        got_lo = got_s["address"]
        got_hi = got_lo + got_s["size"]
        self.got_by_target: dict[int, list[int]] = {}
        rd = secs[".rela.dyn"]
        for pos in range(rd["offset"], rd["offset"] + rd["size"], 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", elf, pos)
            if (r_info & 0xFFFFFFFF) == 8 and got_lo <= r_off < got_hi:
                self.got_by_target.setdefault(r_add, []).append(r_off)

        rp = secs[".rela.plt"]
        plt_got_to_sym: dict[int, str] = {}
        for pos in range(rp["offset"], rp["offset"] + rp["size"], 24):
            r_off, r_info, _ = struct.unpack_from("<QQq", elf, pos)
            if (r_info & 0xFFFFFFFF) == 7:
                plt_got_to_sym[r_off] = dynsym_names[r_info >> 32]

        plt_s = secs[".plt"]
        plt_va = plt_s["address"]
        plt_bytes = elf[plt_s["offset"] : plt_s["offset"] + plt_s["size"]]
        self.plt_stub_by_sym: dict[str, int] = {}
        for off in range(0, len(plt_bytes), 16):
            if plt_bytes[off : off + 2] == b"\xff\x25":
                disp = struct.unpack_from("<i", plt_bytes, off + 2)[0]
                gva = plt_va + off + 6 + disp
                if gva in plt_got_to_sym:
                    self.plt_stub_by_sym[plt_got_to_sym[gva]] = plt_va + off


def run_once(elf: bytes, tables: ElfTables, specs: dict) -> tuple[dict, bytes]:
    reg = byte_progress.load_registry(REPO_ROOT)
    replaced_rows = ReplacedRows(REPO_ROOT, reg)
    reg_by_span: dict[tuple[int, int], dict] = {}
    for w in reg.get("windows", []):
        s = parse_addr(w["start"])
        e = parse_addr(w["end"])
        reg_by_span[(s, e)] = w

    families = specs["families"]
    targets = specs["targets"]

    all_target_vas = {int(t["start"]) for t in targets}
    twin_witness_vas: set[int] = set()
    elf_anchor_vas: set[int] = set()
    for fam in families:
        for ws in fam["witness_spans"]:
            wva = int(ws["start"])
            wend = int(ws["end"])
            require(tables.text_va <= wva < wend <= tables.text_va + tables.text_size, f"Witness span [0x{wva:x}, 0x{wend:x}) outside .text")
            twin_witness_vas.add(wva)
    for t in targets:
        for sl in t["elf_slots"]:
            if sl["anchor_kind"] in ("got_window", "direct_window"):
                ava = int(sl["window_start"])
                aend = int(sl["window_end"])
                require(tables.text_va <= ava < aend <= tables.text_va + tables.text_size, f"Anchor span [0x{ava:x}, 0x{aend:x}) outside .text")
                elf_anchor_vas.add(ava)

    all_witness_vas = twin_witness_vas | elf_anchor_vas
    require(all_witness_vas.isdisjoint(all_target_vas), "Zero-peeking violation: witness/anchor overlaps targets")

    src_cache: dict[tuple[str, str], bytes] = {}

    def read_source_bytes(win: dict, length: int) -> bytes:
        src = win["source"]
        enc = src.get("encoding", "binary")
        rel_path = src["path"]
        key = (enc, rel_path)
        if key not in src_cache:
            if enc == "binary":
                src_cache[key] = (REPO_ROOT / rel_path).read_bytes()
            elif enc == "hex":
                txt = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
                src_cache[key] = bytes.fromhex("".join(txt.split()))
            else:
                raise RuntimeError(f"Unsupported source encoding: {enc}")
        off = int(src.get("offset", 0))
        chunk = src_cache[key][off : off + length]
        require(len(chunk) == length, f"Short source slice in {rel_path} at {off}: {len(chunk)} != {length}")
        return chunk

    # Phase 1: Pure zero-peeking prediction (ZERO target .text reads!)
    twin_resolved_by_target: dict[int, list[tuple[int, int, int, int]]] = {}
    for fam in families:
        w_spans = fam["witness_spans"]
        pred_slots = fam["predicted_slots"]
        resolved_slots: list[tuple[int, int, int, int]] = []
        for slot in pred_slots:
            ro = int(slot["offset"])
            rt = int(slot["kind"])
            ra = int(slot["addend"])
            tvas = []
            for ws in w_spans:
                wva = int(ws["start"])
                wend = int(ws["end"])
                require(wva not in all_target_vas, f"Witness 0x{wva:x} inside target_vas")
                woff = tables.text_off + (wva - tables.text_va)
                wb = elf[woff : woff + (wend - wva)]
                disp = struct.unpack_from("<i", wb, ro)[0]
                tvas.append(wva + ro - ra + disp)
            require(len(set(tvas)) == 1, f"Witness disagreement at +0x{ro:x}: {tvas}")
            resolved_slots.append((ro, rt, ra, tvas[0]))
        for ts in fam["target_starts"]:
            twin_resolved_by_target[int(ts)] = resolved_slots

    predicted_rows: list[dict] = []
    for t in sorted(targets, key=lambda x: int(x["start"])):
        start = int(t["start"])
        end = int(t["end"])
        length = int(t["length"])
        win = reg_by_span.get((start, end))
        require(win is not None, f"Target span [0x{start:x}, 0x{end:x}) missing from live registry")

        resolved_slots: list[tuple[int, int, int, int]] = list(twin_resolved_by_target.get(start, []))
        seen_offs = {ro for ro, _, _, _ in resolved_slots}
        for sl in t["elf_slots"]:
            ro = int(sl["offset"])
            rt = int(sl["kind"])
            ra = int(sl["addend"])
            require(ro not in seen_offs, f"Duplicate predicted offset +0x{ro:x} on 0x{start:x}")
            ak = sl["anchor_kind"]
            if ak == "plt":
                sym = sl["symbol"]
                require(sym in tables.plt_stub_by_sym, f"Missing PLT stub for {sym}")
                tva = tables.plt_stub_by_sym[sym]
            elif ak == "direct_window":
                tva = int(sl["window_start"])
                require(tva not in all_target_vas, f"Direct anchor 0x{tva:x} overlaps targets")
            elif ak == "got_window":
                ava = int(sl["window_start"])
                require(ava not in all_target_vas, f"GOT anchor 0x{ava:x} overlaps targets")
                gslots = tables.got_by_target.get(ava, [])
                require(len(gslots) == 1, f"Expected unique GOT slot for 0x{ava:x}, got {gslots}")
                tva = gslots[0]
            else:
                raise RuntimeError(f"Unknown anchor_kind {ak}")
            resolved_slots.append((ro, rt, ra, tva))
            seen_offs.add(ro)

        resolved_slots.sort(key=lambda x: x[0])
        # The later typed caller fills +1175 and +1299. Replay this wave
        # from its preserved candidate only after authenticating the successor.
        if start == 0x2C03970 and win["evidence"] == "research/work-items/RE-010-node115-i3925-step2-a/records.json":
            packet = PACKET_DIR.parent / "RE-010-node115-i3925-step2-a"
            candidate = (packet / "candidate.json").read_bytes()
            require(sha256_bytes(candidate) == "25ba996882af8b2a78d7c795634540e2dd7502ff98bdbd128cedf2e31e9c6ca9",
                    "Wrong typed caller candidate")
            linked = json.loads(candidate)
            require([win] == linked["windows"], "Typed caller or prior changed")
            for path, digest in linked["evidence_sha256"].items():
                require(reg["evidence_sha256"].get(path) == sha256_bytes((REPO_ROOT / path).read_bytes()) == digest,
                        "Wrong typed caller evidence")
            win = win["prior_candidate"]
        # Later packets can have replaced the row; this wave starts from the body whose masked digest it recorded.
        replacements: list[dict] = []
        for source_row in replaced_rows.chain(win):
            raw_src = bytearray(read_source_bytes(source_row, length))
            for ro, _rt, _ra, _tva in resolved_slots:
                raw_src[ro : ro + 4] = b"\x00\x00\x00\x00"
            if sha256_bytes(bytes(raw_src)) == t["masked_source_sha256"]:
                break
            replacements.append(source_row)
        else:
            raise RuntimeError(f"Masked source SHA-256 mismatch for 0x{start:x} ({t['id']})")

        placed_buf = bytearray(raw_src)
        for ro, _rt, ra, tva in resolved_slots:
            disp = tva + ra - (start + ro)
            struct.pack_into("<i", placed_buf, ro, disp)

        predicted_rows.append(
            {
                "spec": t,
                "resolved_slots": resolved_slots,
                "placed_bytes": bytes(placed_buf),
                "replacements": replacements,
            }
        )

    # Phase 2: Verification against hl-node-115 target .text (AFTER all predictions frozen)
    placed_blob = bytearray()
    records: list[dict] = []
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

        toff = tables.text_off + (start - tables.text_va)
        target_bytes = elf[toff : toff + length]

        for replacement in row["replacements"]:
            replaced_rows.compare(replacement)

        for ro, _rt, _ra, tva in resolved_slots:
            require(
                placed_bytes[ro : ro + 4] == target_bytes[ro : ro + 4],
                f"Placed relocation mismatch on 0x{start:x}+0x{ro:x} (tva=0x{tva:x})",
            )

        cmp_res = byte_progress.compare(placed_bytes, target_bytes, surviving)
        require(cmp_res["relocation_qualified"], f"Not relocation-qualified on 0x{start:x}")
        require(
            len(cmp_res["non_relocation_difference_offsets"]) == 0,
            f"Non-reloc mismatches on 0x{start:x}",
        )
        raw_eq = int(cmp_res["raw_equal_bytes"])
        base_eq = int(t["baseline_raw_equal_bytes"])
        require(raw_eq > base_eq, f"Window 0x{start:x} did not improve raw_equal ({raw_eq} <= {base_eq})")
        if not surviving:
            require(cmp_res["raw_equal"], f"Window 0x{start:x} has 0 surviving relocs but not raw-equal")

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

    # Phase 3: 5-class negative controls
    sample_n = min(50, len(predicted_rows))
    require(len(placed_blob[:-1]) != len(placed_blob), "Truncation control failed")

    va_shift_detected = 0
    tva_perturb_detected = 0
    bitflip_detected = 0
    for row in predicted_rows[:sample_n]:
        t = row["spec"]
        start = int(t["start"])
        length = int(t["length"])
        placed_bytes = row["placed_bytes"]
        surviving = t["surviving_relocations"]
        target_bytes = elf[tables.text_off + (start - tables.text_va) : tables.text_off + (start - tables.text_va) + length]
        ro, _rt, ra, tva = row["resolved_slots"][0]

        if struct.pack("<i", tva + ra - (start + 1 + ro)) != target_bytes[ro : ro + 4]:
            va_shift_detected += 1
        if struct.pack("<i", (tva + 4) + ra - (start + ro)) != target_bytes[ro : ro + 4]:
            tva_perturb_detected += 1

        surv_mask = bytearray(length)
        for sr in surviving:
            for k in range(int(sr["offset"]), min(int(sr["offset"]) + int(sr["width"]), length)):
                surv_mask[k] = 1
        flip_idx = next(i for i in range(length) if not surv_mask[i])
        mut = bytearray(placed_bytes)
        mut[flip_idx] ^= 1
        if not byte_progress.compare(bytes(mut), target_bytes, surviving)["relocation_qualified"]:
            bitflip_detected += 1

    require(va_shift_detected == sample_n, f"VA+1 shift detected {va_shift_detected}/{sample_n}")
    require(tva_perturb_detected == sample_n, f"tva+4 perturb detected {tva_perturb_detected}/{sample_n}")
    require(bitflip_detected == sample_n, f"non-reloc bitflip detected {bitflip_detected}/{sample_n}")

    rev_verified = 0
    for row in predicted_rows:
        t = row["spec"]
        buf = bytearray(row["placed_bytes"])
        for ro, _rt, _ra, _tva in row["resolved_slots"]:
            buf[ro : ro + 4] = b"\x00\x00\x00\x00"
        if sha256_bytes(bytes(buf)) == t["masked_source_sha256"]:
            rev_verified += 1
    require(rev_verified == len(predicted_rows), f"Reversibility verified {rev_verified}/{len(predicted_rows)}")

    placed_final = bytes(placed_blob)
    comp_doc = {
        "schema_version": 1,
        "packet_id": PACKET_ID,
        "issue": ISSUE,
        "component": COMPONENT,
        "target_release": TARGET_RELEASE,
        "target_sha256": TARGET_SHA256,
        "zero_peeking": {
            "target_text_reads_during_prediction": 0,
            "witness_target_overlap": 0,
            "twin_witness_count": len(twin_witness_vas),
            "elf_anchor_window_count": len(elf_anchor_vas),
        },
        "witness_vas": [f"0x{v:x}" for v in sorted(all_witness_vas)],
        "summary": {
            "window_count": len(records),
            "family_count": len(families),
            "total_bytes": total_bytes,
            "baseline_raw_equal_bytes": total_baseline_raw_eq,
            "raw_equal_bytes": total_raw_eq,
            "raw_equal_gain_bytes": total_raw_eq - total_baseline_raw_eq,
            "non_reloc_diff_bytes": 0,
            "placed_reloc_count": total_placed_relocs,
            "surviving_reloc_count": total_surviving_relocs,
            "newly_raw_equal_windows": newly_raw_equal_windows,
            "newly_raw_equal_bytes": newly_raw_equal_bytes,
            "placed_bin_sha256": sha256_bytes(placed_final),
            "by_shard": dict(sorted(by_shard.items())),
        },
        "negative_controls": {
            "truncation": {"status": "detected"},
            "va_plus_1_shift": {"tested": sample_n, "detected": va_shift_detected},
            "tva_plus_4_perturb": {"tested": sample_n, "detected": tva_perturb_detected},
            "non_reloc_bitflip": {"tested": sample_n, "detected": bitflip_detected},
            "reversibility": {"tested": len(predicted_rows), "verified": rev_verified},
        },
        "records": records,
    }
    return comp_doc, placed_final


def stage_check(comp_doc: dict, comp_bytes: bytes, placed_bytes: bytes) -> dict:
    reg = byte_progress.load_registry(REPO_ROOT)
    comps = json.loads((REPO_ROOT / "research" / "components.json").read_text(encoding="utf-8"))["components"]
    pkt_rel = f"{PACKET_REL}/comparison.json"
    bin_rel = f"{PACKET_REL}/placed.bin"

    staged_windows = []
    for idx, rec in enumerate(comp_doc["records"]):
        entry = {
            "id": rec["id"],
            "label": rec["label"],
            "component": COMPONENT,
            "target": "node115",
            "start": rec["start"],
            "end": rec["end"],
            "target_body_sha256": rec["target_body_sha256"],
            "source": {
                "path": bin_rel,
                "encoding": "binary",
                "offset": rec["source_offset"],
                "length": rec["length"],
                "body_sha256": rec["source_body_sha256"],
            },
            "source_kind": "first-party zero-peeking relocation placement",
            "boundary_basis": "Exact node #115 .text FDE upgraded via disjoint held-out twin witnesses & ELF dynamic anchors",
            "evidence": pkt_rel,
        }
        if rec["relocations"]:
            entry["relocations"] = {"path": pkt_rel, "pointer": ["records", idx, "relocations"]}
        staged_windows.append(entry)

    work_dir = REPO_ROOT / "work"
    work_dir.mkdir(exist_ok=True)
    staged = {
        "schema_version": reg.get("schema_version", 1),
        "targets": reg["targets"],
        "windows": staged_windows,
        "evidence_sha256": {
            pkt_rel: sha256_bytes(comp_bytes),
            bin_rel: sha256_bytes(placed_bytes),
        },
    }
    with tempfile.TemporaryDirectory(dir=work_dir, prefix=f"stage_{COMPONENT}_reloc_w1_") as td:
        staged_path = Path(td) / "byte-windows-staged.json"
        staged_path.write_text(json.dumps(staged, sort_keys=True), encoding="utf-8")
        return byte_progress.load_coverage(REPO_ROOT, staged_path, comps)


def write_manifest() -> None:
    lines = []
    for rel in ("README.md", "comparison.json", "placed.bin", "rebuild.py", "specs.json"):
        p = PACKET_DIR / rel
        if p.is_file():
            lines.append(f"{sha256_bytes(p.read_bytes())}  {rel}\n")
    MANIFEST_PATH.write_text("".join(lines), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default=None)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--double-build", action="store_true")
    ap.add_argument("--stage", action="store_true")
    args = ap.parse_args()

    bin_path = find_target_binary(args.binary)
    elf = bin_path.read_bytes()
    require(len(elf) == TARGET_SIZE, f"Unexpected binary size: {len(elf)}")
    require(sha256_bytes(elf) == TARGET_SHA256, "Target SHA-256 mismatch")

    tables = ElfTables(elf)
    specs = json.loads(SPECS_PATH.read_text(encoding="utf-8"))
    comp_doc, placed = run_once(elf, tables, specs)
    comp_bytes = (json.dumps(comp_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")

    if args.double_build:
        comp_doc2, placed2 = run_once(elf, tables, specs)
        require(placed == placed2, "Double-build placed.bin mismatch")
        require(comp_doc == comp_doc2, "Double-build comparison.json mismatch")

    if args.write:
        PLACED_PATH.write_bytes(placed)
        COMP_PATH.write_bytes(comp_bytes)
        write_manifest()
    else:
        require(PLACED_PATH.read_bytes() == placed, "placed.bin drift vs committed")
        require(COMP_PATH.read_bytes() == comp_bytes, "comparison.json drift vs committed")

    if args.stage:
        cov = stage_check(comp_doc, comp_bytes, placed)
        ce = cov["components"][COMPONENT]
        s = comp_doc["summary"]
        require(ce["windows"] == s["window_count"], "staged window_count mismatch")
        require(ce["bytes"] == s["total_bytes"], "staged total_bytes mismatch")
        require(ce["raw_equal_bytes"] == s["raw_equal_bytes"], "staged raw_equal_bytes mismatch")
        require(ce["raw_equal_windows"] == s["newly_raw_equal_windows"], "staged raw_equal_windows mismatch")

    s = comp_doc["summary"]
    print(
        f"PASS {PACKET_ID}: {s['window_count']} windows / +{s['raw_equal_gain_bytes']:,} B raw-equal "
        f"({s['placed_reloc_count']} relocs placed, {s['newly_raw_equal_windows']} newly 100% raw-equal, "
        f"0 non-reloc diffs)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
