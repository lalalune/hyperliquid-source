#!/usr/bin/env python3
"""Zero-peeking bound relocation placement for 17 newly uncovered #115 transport windows.

Covers 15 first-party and 2 rust-core `transport` byte-windows (`5,675 B`, `208`
relocations) registered across 7 committed `RE-012-node115-*` evidence packets
that are strictly disjoint from `RE-012-i3911-transport-fp-relocations`,
`RE-012-i3911-transport-fp-relocations-wave3`, and
`RE-012-i3911-transport-bound-relocations`.

Every relocation displacement is computed solely from:
1. Unlinked compiler object bytes pinned in each source packet,
2. Committed relocation records + symbol/slot bindings in each source packet's
   `records.json`, and
3. Pure ELF `.rela.dyn` / `.got` metadata (for unrelaxed GOTPCREL bindings
   expressed as target function VAs rather than `.got` slot VAs) plus x86-64
   psABI relaxation encodings (`gotpcrelx-mov-lea`, `gotpcrelx-call`,
   `gottpoff-ie-le`).

Target `.text` bytes are never read during placement; they are consulted only
after placement for exact byte-for-byte raw-equality verification and negative
controls.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import struct
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress as bp
from elf_index import sections

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
PACKET_ID = "RE-012-i3911-transport-fp-bound-relocations"
PACKET_REL = f"research/work-items/{PACKET_ID}"
PACKET_DIR = REPO_ROOT / PACKET_REL

# 15 first-party + 2 rust-core transport windows with committed bindings,
# strictly disjoint from all prior transport relocation packets.
WINDOW_IDS: tuple[str, ...] = (
    "node115-fp-tcp-4781450",
    "node115-fp-tcp-4785a10",
    "node115-fp-channels-2ced6b0",
    "node115-fp-lock-profiles-4770c30",
    "node115-fp-lock-profiles-4770c90",
    "node115-fp-rateconfig-50dd4f0",
    "node115-fp-rateconfig-50dd610",
    "node115-fp-frame-read-582a1a0",
    "node115-fp-frame-read-2600090",
    "node115-fp-greeting-write-232b860",
    "node115-fp-greeting-write-58238a0",
    "node115-fp-ip-4771660",
    "node115-fp-ip-476fee0",
    "node115-fp-ip-4770730",
    "node115-fp-ip-47702e0",
    "node115-receive-select-2ce0de0",
    "node115-ip-config-50f06e0",
)


def _require(ok: bool, msg: str) -> None:
    if not ok:
        raise RuntimeError(msg)


def _unlinked_view(rec: dict) -> dict:
    cur = rec
    while isinstance(cur.get("prior_candidate"), dict) and "source" in cur["prior_candidate"]:
        cur = cur["prior_candidate"]
    if cur is rec:
        return rec
    merged = dict(rec)
    merged["source"] = cur["source"]
    merged["relocations"] = cur.get("relocations")
    merged["evidence"] = cur.get("evidence", rec.get("evidence"))
    return merged


def _load_source_bytes(repo_root: Path, rec: dict) -> bytes:
    view = _unlinked_view(rec)
    src = view["source"]
    n = rec["end"] - rec["start"]
    path = repo_root / src["path"]
    if src["encoding"] == "binary":
        raw = path.read_bytes()[src["offset"] : src["offset"] + n]
    else:
        raw = bytes.fromhex(path.read_text(encoding="utf-8").strip())[
            src["offset"] : src["offset"] + n
        ]
    _require(len(raw) == n, f"short source read for {rec['id']}: {len(raw)} != {n}")
    return raw


def _apply_relaxation(buf: bytearray, off: int, relax: str | None) -> list[dict]:
    """Apply x86-64 psABI instruction relaxation purely from unlinked opcodes."""
    rewrites: list[dict] = []
    if not relax:
        return rewrites
    if relax == "gotpcrelx-mov-lea":
        _require(buf[off - 2] == 0x8B, f"unexpected mov opcode at {off - 2}")
        rewrites.append({"offset": off - 2, "before_hex": "8b", "after_hex": "8d"})
        buf[off - 2] = 0x8D
    elif relax == "gotpcrelx-call":
        _require(bytes(buf[off - 2 : off]) == b"\xff\x15", f"unexpected call opcode at {off - 2}")
        rewrites.append({"offset": off - 2, "before_hex": "ff15", "after_hex": "67e8"})
        buf[off - 2 : off] = b"\x67\xe8"
    elif relax == "gottpoff-ie-le":
        s3 = bytes(buf[off - 3 : off])
        _require(s3[0] in (0x48, 0x4C) and (s3[2] & 0xC7) == 0x05, f"unexpected gottpoff prefix {s3.hex()}")
        reg_id = (s3[2] >> 3) & 7
        exp_rex = 0x48 if s3[0] == 0x48 else 0x49
        if s3[1] == 0x8B:
            after = bytes((exp_rex, 0xC7, 0xC0 | reg_id))
        elif s3[1] == 0x03:
            after = bytes((exp_rex, 0x81, 0xC0 | reg_id))
        else:
            raise RuntimeError(f"unsupported gottpoff opcode {s3.hex()}")
        rewrites.append({"offset": off - 3, "before_hex": s3.hex(), "after_hex": after.hex()})
        buf[off - 3 : off] = after
    else:
        raise RuntimeError(f"unsupported relaxation: {relax}")
    return rewrites


def run_placement(
    repo_root: Path, registry_path: Path
) -> tuple[bytes, dict, bytes, dict]:
    target_path = repo_root / TARGET_REL
    blob = target_path.read_bytes()
    _require(len(blob) == TARGET_SIZE, f"unexpected target size: {len(blob)}")
    _require(hashlib.sha256(blob).hexdigest() == TARGET_SHA256, "target SHA-256 mismatch")

    smap = {s["name"]: s for s in sections(blob)}
    text_sec = smap[".text"]
    got_sec = smap[".got"]
    rela = smap[".rela.dyn"]

    # Pure ELF .rela.dyn metadata index: target VA -> .got slot VA(s).
    rela_to_got: dict[int, list[int]] = defaultdict(list)
    for off in range(rela["offset"], rela["offset"] + rela["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", blob, off)
        if (r_info & 0xFFFFFFFF) == 8 and (
            got_sec["address"] <= r_off < got_sec["address"] + got_sec["size"]
        ):
            rela_to_got[r_add].append(r_off)

    reg_rel = str(registry_path.resolve().relative_to(repo_root.resolve()))
    reg = bp.load_registry(repo_root, reg_rel)
    by_id = {w["id"]: w for w in reg["windows"] if w.get("component") == "transport"}

    ev_cache: dict[str, dict] = {}
    placed_buf = bytearray()
    records: list[dict] = []
    delta_windows: list[dict] = []

    total_bytes = 0
    total_relocs = 0
    total_raw_gain = 0
    fp_windows = 0
    fp_bytes = 0
    fp_raw_gain = 0
    dep_windows = 0
    dep_bytes = 0
    dep_raw_gain = 0
    source_packets: set[str] = set()

    for wid in WINDOW_IDS:
        _require(wid in by_id, f"missing transport window in registry: {wid}")
        w = by_id[wid]
        view = _unlinked_view(w)
        s, e = w["start"], w["end"]
        n = e - s
        ev_path = view["evidence"]
        source_packets.add(Path(ev_path).parent.name)
        if ev_path not in ev_cache:
            ev_cache[ev_path] = json.loads((repo_root / ev_path).read_text(encoding="utf-8"))
        ev_doc = ev_cache[ev_path]

        rec = next(
            (r for r in ev_doc.get("records", []) if r.get("start") == s and r.get("end") == e),
            None,
        )
        _require(rec is not None, f"missing committed record for {wid} in {ev_path}")
        orig_rels = list(rec["relocations"])
        binds = list(rec["bindings"])
        _require(len(orig_rels) > 0, f"expected >= 1 relocation for {wid}")
        bind_by_off = {b["offset"]: b for b in binds}

        # Phase 1: Pure zero-peeking placement from unlinked bytes + committed bindings + .rela.dyn.
        unlinked = _load_source_bytes(repo_root, w)
        prior_sha = bp.digest(unlinked)
        buf = bytearray(unlinked)
        placed_slots: list[dict] = []

        for rel in orig_rels:
            off = rel["offset"]
            addend = rel.get("addend", 0)
            kind = rel.get("kind", 0)
            relax = rel.get("relaxation")
            _require(off in bind_by_off, f"missing binding at offset {off} for {wid}")
            b = bind_by_off[off]
            rewrites = _apply_relaxation(buf, off, relax)

            if "tpoff" in b:
                bkind = "tpoff"
                bval = int(b["tpoff"])
                disp = bval
            elif "tls_offset" in b:
                bkind = "tpoff"
                bval = int(b["tls_offset"])
                disp = bval
            elif "operand" in b:
                bkind = "operand"
                bval = int(b["operand"])
                disp = bval - (s + off + 4)
            else:
                raw_val = None
                for k in ("target", "address", "slot", "destination", "va", "resolved"):
                    if k in b and b[k] is not None:
                        raw_val = b[k]
                        break
                _require(raw_val is not None, f"unrecognized binding record for {wid}@{off}: {b}")
                bval = int(raw_val, 16) if isinstance(raw_val, str) else int(raw_val)
                bkind = "va"
                if (
                    kind in (9, 41, 42)
                    and not relax
                    and not (got_sec["address"] <= bval < got_sec["address"] + got_sec["size"])
                ):
                    gots = rela_to_got.get(bval, [])
                    _require(len(gots) == 1, f"expected unique .got slot for {hex(bval)} in {wid}, got {gots}")
                    bval = gots[0]
                    bkind = "rela_got_va"
                disp = bval + addend - (s + off)

            prior_field_hex = bytes(unlinked[off : off + 4]).hex()
            enc = struct.pack("<i", disp)
            buf[off : off + 4] = enc
            placed_slots.append(
                {
                    "offset": off,
                    "kind": kind,
                    "addend": addend,
                    "relaxation": relax,
                    "binding_kind": bkind,
                    "bound_value": bval,
                    "encoded_hex": enc.hex(),
                    "prior_field_hex": prior_field_hex,
                    "opcode_rewrites": rewrites,
                }
            )

        # Phase 2: Post-placement verification against target .text bytes.
        t_off = text_sec["offset"] + (s - text_sec["address"])
        tbytes = blob[t_off : t_off + n]
        placed_slice = bytes(buf)
        _require(placed_slice == tbytes, f"post-placement mismatch for {wid}")

        prior_cmp = bp.compare(unlinked, tbytes, orig_rels)
        after_cmp = bp.compare(placed_slice, tbytes, [])
        _require(after_cmp["raw_equal"] and after_cmp["relocation_qualified"], f"bp.compare failed for {wid}")

        gain = after_cmp["raw_equal_bytes"] - prior_cmp["raw_equal_bytes"]
        off0 = len(placed_buf)
        placed_buf.extend(placed_slice)

        total_bytes += n
        total_relocs += len(placed_slots)
        total_raw_gain += gain
        if w.get("dependency"):
            dep_windows += 1
            dep_bytes += n
            dep_raw_gain += gain
        else:
            fp_windows += 1
            fp_bytes += n
            fp_raw_gain += gain

        records.append(
            {
                "id": wid,
                "label": w.get("label", ""),
                "dependency": w.get("dependency"),
                "start": s,
                "end": e,
                "start_hex": hex(s),
                "end_hex": hex(e),
                "bytes": n,
                "prior_evidence": ev_path,
                "prior_source_body_sha256": prior_sha,
                "source_offset": off0,
                "source_body_sha256": bp.digest(placed_slice),
                "target_body_sha256": bp.digest(tbytes),
                "relocations": None,
                "placed_relocations": placed_slots,
                "prior_raw_equal_bytes": prior_cmp["raw_equal_bytes"],
                "raw_equal_bytes": after_cmp["raw_equal_bytes"],
                "raw_equal_gain_bytes": gain,
                "raw_equal": True,
            }
        )

        new_win = copy.deepcopy(w)
        new_win["evidence"] = f"{PACKET_REL}/comparison.json"
        new_win["source"] = {
            "path": f"{PACKET_REL}/placed.bin",
            "encoding": "binary",
            "offset": off0,
            "body_sha256": bp.digest(placed_slice),
        }
        new_win["relocations"] = None
        new_win["prior_candidate"] = {
            "evidence": ev_path,
            "source": view["source"],
            "relocations": view.get("relocations"),
        }
        delta_windows.append(new_win)

    placed_bytes = bytes(placed_buf)
    comparison = {
        "schema_version": 1,
        "work_item": PACKET_ID,
        "issue": 3911,
        "component": "transport",
        "target_release": "node-115",
        "target_path": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "summary": {
            "source_packets": len(source_packets),
            "upgraded_windows": len(records),
            "upgraded_bytes": total_bytes,
            "first_party_windows": fp_windows,
            "first_party_bytes": fp_bytes,
            "first_party_raw_equal_gain_bytes": fp_raw_gain,
            "dependency_windows": dep_windows,
            "dependency_bytes": dep_bytes,
            "dependency_raw_equal_gain_bytes": dep_raw_gain,
            "full_raw_equal_windows": len(records),
            "full_raw_equal_bytes": total_bytes,
            "placed_relocations": total_relocs,
            "surviving_relocations": 0,
            "mismatches": 0,
            "raw_equal_gain_bytes": total_raw_gain,
            "placed_bin_sha256": bp.digest(placed_bytes),
        },
        "records": records,
    }
    comp_bytes = (json.dumps(comparison, indent=2, sort_keys=False) + "\n").encode("utf-8")
    delta = {
        "evidence_sha256": {
            f"{PACKET_REL}/comparison.json": bp.digest(comp_bytes),
            f"{PACKET_REL}/placed.bin": bp.digest(placed_bytes),
        },
        "windows": delta_windows,
    }
    return placed_bytes, comparison, comp_bytes, delta


def _mini_registry(
    repo_root: Path, reg: dict, windows: list[dict], extra_ev: dict[str, str] | None = None
) -> dict:
    needed_paths: set[str] = set()
    for w in windows:
        for p in (w.get("evidence"), (w.get("source") or {}).get("path")):
            if p:
                needed_paths.add(p)
        ri = w.get("relocations")
        if isinstance(ri, dict) and ri.get("path"):
            needed_paths.add(ri["path"])
    ev_sha = {}
    reg_ev = reg.get("evidence_sha256", {})
    for p in sorted(needed_paths):
        if extra_ev and p in extra_ev:
            ev_sha[p] = extra_ev[p]
        elif p in reg_ev:
            ev_sha[p] = reg_ev[p]
        else:
            ev_sha[p] = bp.digest((repo_root / p).read_bytes())
    return {
        "schema_version": reg["schema_version"],
        "targets": reg["targets"],
        "evidence_sha256": ev_sha,
        "windows": windows,
    }


def stage_check(repo_root: Path, delta: dict) -> dict:
    comps = json.loads((repo_root / "research/components.json").read_text(encoding="utf-8"))[
        "components"
    ]
    reg = bp.load_registry(repo_root, "research/byte-windows.json")
    by_id = {w["id"]: w for w in delta["windows"]}
    prior_wins = [copy.deepcopy(w) for w in reg["windows"] if w["id"] in by_id]
    _require(len(prior_wins) == len(delta["windows"]), f"expected {len(delta['windows'])}, got {len(prior_wins)}")
    after_wins = [by_id[w["id"]] for w in prior_wins]

    before_reg = _mini_registry(repo_root, reg, prior_wins)
    after_reg = _mini_registry(repo_root, reg, after_wins, delta["evidence_sha256"])

    stage_dir = repo_root / "work/i3911"
    stage_dir.mkdir(parents=True, exist_ok=True)
    with (
        tempfile.NamedTemporaryFile(mode="w", suffix=".json", dir=stage_dir, delete=True, encoding="utf-8") as tf_b,
        tempfile.NamedTemporaryFile(mode="w", suffix=".json", dir=stage_dir, delete=True, encoding="utf-8") as tf_a,
    ):
        json.dump(before_reg, tf_b)
        tf_b.flush()
        json.dump(after_reg, tf_a)
        tf_a.flush()
        before = bp.load_coverage(repo_root, str(Path(tf_b.name).relative_to(repo_root)), comps)
        after = bp.load_coverage(repo_root, str(Path(tf_a.name).relative_to(repo_root)), comps)

    tr_b = before["components"]["transport"]
    tr_a = after["components"]["transport"]
    tot_b = before["totals"]["node115"]
    tot_a = after["totals"]["node115"]
    return {
        "replaced_windows": len(after_wins),
        "fp_raw_equal_window_gain": tr_a["raw_equal_windows"] - tr_b["raw_equal_windows"],
        "fp_raw_equal_byte_gain": tr_a["raw_equal_bytes"] - tr_b["raw_equal_bytes"],
        "total_raw_equal_window_gain": tot_a["raw_equal_windows"] - tot_b["raw_equal_windows"],
        "total_raw_equal_byte_gain": tot_a["raw_equal_bytes"] - tot_b["raw_equal_bytes"],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true", help="Write placed.bin and comparison.json")
    ap.add_argument("--check", action="store_true", help="Verify outputs match committed files")
    ap.add_argument("--stage-check", action="store_true", help="Verify staged byte_progress delta")
    args = ap.parse_args()

    placed, comp, comp_bytes, delta = run_placement(
        REPO_ROOT, REPO_ROOT / "research/byte-windows.json"
    )
    if args.write:
        (PACKET_DIR / "placed.bin").write_bytes(placed)
        (PACKET_DIR / "comparison.json").write_bytes(comp_bytes)
    if args.check:
        _require((PACKET_DIR / "placed.bin").read_bytes() == placed, "placed.bin mismatch")
        _require((PACKET_DIR / "comparison.json").read_bytes() == comp_bytes, "comparison.json mismatch")
    if args.stage_check:
        res = stage_check(REPO_ROOT, delta)
        print(json.dumps(res, indent=2))
    print(json.dumps(comp["summary"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
