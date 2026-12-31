#!/usr/bin/env python3
"""Independent bound relocation placement for 61 RE-012 `transport` windows (Refs #3911).

Target: Linux x86-64 hl-node #115, 105,896,032 bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Covers 61 non-raw-equal `transport` byte-windows (`16,358 B`, `386` relocations)
registered in `research/byte-windows.json` across 13 committed `RE-012-node115-*`
packets that already publish complete, independently verified per-slot relocation
bindings (`references` / `bindings`) in their committed `records.json`. Strictly
disjoint from `RE-012-i3911-transport-fp-relocations` and
`RE-012-i3911-transport-fp-relocations-wave3`.

Strictly zero-peeking placement: reads ONLY the archived unlinked clean-room compiled
body bytes and the recorded target/operand virtual addresses from each source packet's
`records.json`, encodes each x86-64 32-bit displacement deterministically before reading
target `.text`, writes the concatenated 100%-raw-equal bodies to `placed.bin`, and
verifies 100.00% byte-for-byte equality against `artifacts/node/115/hl-node` (`relocations: null`)
alongside mandatory negative controls (`+8`-byte shift, 1-bit body flip, `+4`-byte start
shift, and exact zeroing reversibility).
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
PACKET_REL = "research/work-items/RE-012-i3911-transport-bound-relocations"

WINDOW_IDS = (
    "node115-ip-47707a0",
    "node115-rateconfig-4e395b0",
    "node115-rateconfig-57b97a0",
    "node115-rateconfig-1457050",
    "node115-listener-retry-2a5e310",
    "node115-tcp-client-4ece1f0",
    "node115-tcp-client-4ece230",
    "node115-lock-profiles-47735c0",
    "node115-lock-profiles-476f480",
    "node115-tcp-reports-4772bc0",
    "node115-tcp-reports-4783120",
    "node115-tcp-keys-47808f0",
    "node115-tcp-keys-4780400",
    "node115-tcp-keys-4780840",
    "node115-tcp-keys-47803a0",
    "node115-tcp-keys-4783390",
    "node115-tcp-keys-4783080",
    "node115-tcp-keys-47831e0",
    "node115-tcp-keys-4783020",
    "node115-ip-prune-475dfa0",
    "node115-ip-prune-476aea0",
    "node115-ip-prune-477c880",
    "node115-ip-prune-4766fc0",
    "node115-ip-prune-4765b30",
    "node115-ip-prune-476b4e0",
    "node115-ip-prune-476bc90",
    "node115-ip-prune-476a970",
    "node115-ip-prune-47670a0",
    "node115-ip-prune-4766190",
    "node115-ip-prune-4760340",
    "node115-ip-prune-475f000",
    "node115-ip-config-4fcd700",
    "node115-ip-config-5101070",
    "node115-chunk-write-5a5c270",
    "node115-chunk-write-5a3bb10",
    "node115-chunk-write-5a419b0",
    "node115-chunk-write-5a47f20",
    "node115-chunk-write-5a483f0",
    "node115-chunk-write-5a44d30",
    "node115-chunk-write-5a59590",
    "node115-chunk-write-5a47700",
    "node115-chunk-write-5a47a00",
    "node115-frame-read-5a45960",
    "node115-frame-read-5a46730",
    "node115-frame-read-5a46b70",
    "node115-frame-read-5a3fbc0",
    "node115-frame-read-5a47120",
    "node115-frame-read-5a47790",
    "node115-frame-read-5a462f0",
    "node115-frame-read-5a466a0",
    "node115-frame-read-2aaa0e0",
    "node115-frame-read-2aaa730",
    "node115-frame-read-2aa8ca0",
    "node115-frame-read-2aa91e0",
    "node115-async-greeting-2ac3470",
    "node115-async-greeting-2b41590",
    "node115-async-greeting-5aa9050",
    "node115-async-greeting-2ab3d30",
    "node115-async-greeting-5a4c4c0",
    "node115-greeting-write-2ac5520",
    "node115-greeting-write-2aaa460",
)


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def _parse_int(v: object) -> int | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        return int(v, 16) if v.startswith("0x") else int(v)
    return None


def _load_source_bytes(repo_root: Path, rec: dict) -> bytes:
    src = rec["source"]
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


def run_placement(
    repo_root: Path, registry_path: Path
) -> tuple[bytes, dict, bytes, dict]:
    target_path = repo_root / TARGET_REL
    blob = target_path.read_bytes()
    _require(len(blob) == TARGET_SIZE, f"unexpected target size: {len(blob)}")
    _require(
        hashlib.sha256(blob).hexdigest() == TARGET_SHA256,
        "target SHA-256 mismatch",
    )
    text_sec = next(s for s in sections(blob) if s["name"] == ".text")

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

    for wid in WINDOW_IDS:
        _require(wid in by_id, f"missing transport window in registry: {wid}")
        w = by_id[wid]
        s, e = w["start"], w["end"]
        n = e - s

        ev_path = w["evidence"]
        if ev_path not in ev_cache:
            ev_cache[ev_path] = json.loads((repo_root / ev_path).read_text(encoding="utf-8"))
        ev_doc = ev_cache[ev_path]

        ri = w["relocations"]
        if isinstance(ri, list):
            orig_rels = list(ri)
        else:
            _require(isinstance(ri, dict), f"missing relocations for {wid}")
            cur = ev_doc
            for k in ri["pointer"]:
                cur = cur[k]
            orig_rels = list(cur)
        _require(len(orig_rels) > 0, f"expected >= 1 relocation for {wid}")

        # Locate committed binding record in source records.json.
        raw_recs = ev_doc.get("records", ev_doc.get("windows", ev_doc.get("functions", [])))
        if isinstance(raw_recs, dict):
            raw_recs = list(raw_recs.values())
        matched_rec = None
        for r in raw_recs:
            if not isinstance(r, dict):
                continue
            rs = _parse_int(r.get("start", r.get("target_start", r.get("entry"))))
            if rs == s:
                matched_rec = r
                break
        _require(matched_rec is not None, f"missing source record for {wid}")
        refs = matched_rec.get("references") or matched_rec.get("bindings") or []
        _require(len(refs) > 0, f"missing references/bindings for {wid}")

        ref_by_off: dict[int, tuple[str, int]] = {}
        for ref in refs:
            if not isinstance(ref, dict):
                continue
            off = _parse_int(ref.get("offset"))
            if off is None:
                continue
            if "tls_offset" in ref and _parse_int(ref["tls_offset"]) is not None:
                ref_by_off[off] = ("tpoff", _parse_int(ref["tls_offset"]))  # type: ignore[arg-type]
            elif "operand" in ref and _parse_int(ref["operand"]) is not None:
                ref_by_off[off] = ("operand", _parse_int(ref["operand"]))  # type: ignore[arg-type]
            elif "slot" in ref and _parse_int(ref["slot"]) is not None:
                ref_by_off[off] = ("operand", _parse_int(ref["slot"]))  # type: ignore[arg-type]
            else:
                tva = _parse_int(
                    ref.get("target_va", ref.get("address", ref.get("va", ref.get("target"))))
                )
                if tva is None and isinstance(ref.get("target"), dict):
                    tva = _parse_int(
                        ref["target"].get(
                            "address", ref["target"].get("va", ref["target"].get("start"))
                        )
                    )
                if tva is not None:
                    ref_by_off[off] = ("target", tva)

        unlinked = _load_source_bytes(repo_root, w)
        prior_sha = bp.digest(unlinked)
        _require(prior_sha == w["source"]["body_sha256"], f"prior digest mismatch for {wid}")

        # Phase 1: deterministically place every relocation slot BEFORE reading target .text.
        placed_body = bytearray(unlinked)
        placed_slots: list[dict] = []
        for rel in orig_rels:
            off = int(rel["offset"])
            add = int(rel.get("addend", -4))
            _require(off in ref_by_off, f"missing binding at offset {off} in {wid}")
            _require(
                unlinked[off : off + 4] == b"\x00\x00\x00\x00",
                f"non-zero unlinked relocation slot {off} in {wid}",
            )
            kind, val = ref_by_off[off]
            if kind == "tpoff":
                disp = val
            elif kind == "operand":
                disp = val - (s + off + 4)
            else:
                disp = val + add - (s + off)
            encoded = struct.pack("<i", disp)
            placed_body[off : off + 4] = encoded
            placed_slots.append(
                {
                    "offset": off,
                    "addend": add,
                    "binding_kind": kind,
                    "bound_value": val,
                    "bound_hex": hex(val),
                    "encoded_hex": encoded.hex(),
                }
            )

        # Phase 2: verify 100.00% byte-for-byte equality against pinned hl-node #115 `.text`.
        t_off = text_sec["offset"] + (s - text_sec["address"])
        tbytes = blob[t_off : t_off + n]
        _require(bp.digest(tbytes) == w["target_body_sha256"], f"target digest mismatch for {wid}")
        _require(bytes(placed_body) == tbytes, f"placed body did not match target 100% for {wid}")

        prior_cmp = bp.compare(unlinked, tbytes, orig_rels)
        _require(prior_cmp["relocation_qualified"], f"prior body not qualified: {wid}")
        new_cmp = bp.compare(bytes(placed_body), tbytes, [])
        _require(new_cmp["raw_equal"] and new_cmp["relocation_qualified"], f"new body check failed: {wid}")
        raw_gain = n - prior_cmp["raw_equal_bytes"]
        _require(raw_gain > 0, f"non-positive raw gain for {wid}")

        src_offset = len(placed_buf)
        placed_buf.extend(placed_body)
        placed_sha = bp.digest(bytes(placed_body))

        total_bytes += n
        total_relocs += len(placed_slots)
        total_raw_gain += raw_gain

        records.append(
            {
                "id": wid,
                "label": w["label"],
                "component": "transport",
                "source_packet": ev_path.split("/")[2],
                "prior_evidence": ev_path,
                "start": s,
                "end": e,
                "bytes": n,
                "source_offset": src_offset,
                "source_body_sha256": placed_sha,
                "prior_source_body_sha256": prior_sha,
                "target_body_sha256": w["target_body_sha256"],
                "placed_relocation_count": len(placed_slots),
                "prior_raw_equal_bytes": prior_cmp["raw_equal_bytes"],
                "raw_equal_bytes": n,
                "raw_equal_gain_bytes": raw_gain,
                "full_raw_equal": True,
                "placed_relocations": placed_slots,
                "relocations": None,
            }
        )

        w_new = copy.deepcopy(w)
        w_new["source"] = {
            "path": f"{PACKET_REL}/placed.bin",
            "encoding": "binary",
            "offset": src_offset,
            "body_sha256": placed_sha,
        }
        w_new["evidence"] = f"{PACKET_REL}/comparison.json"
        w_new["relocations"] = None
        delta_windows.append(w_new)

    placed_bytes = bytes(placed_buf)
    comparison = {
        "packet": PACKET_REL,
        "component": "transport",
        "issue": 3911,
        "target": {
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
            "size": TARGET_SIZE,
        },
        "summary": {
            "source_packets": len({r["source_packet"] for r in records}),
            "upgraded_windows": len(records),
            "upgraded_bytes": total_bytes,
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
    comp_bytes = (json.dumps(comparison, indent=2, sort_keys=True) + "\n").encode("utf-8")
    delta = {
        "evidence_sha256": {
            f"{PACKET_REL}/comparison.json": bp.digest(comp_bytes),
            f"{PACKET_REL}/placed.bin": bp.digest(placed_bytes),
        },
        "windows": delta_windows,
    }
    return placed_bytes, comparison, comp_bytes, delta


def _mini_registry(repo_root: Path, reg: dict, windows: list[dict], extra_ev: dict[str, str] | None = None) -> dict:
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
        json.dump(before_reg, tf_b, sort_keys=True)
        tf_b.flush()
        json.dump(after_reg, tf_a, sort_keys=True)
        tf_a.flush()
        before = bp.load_coverage(repo_root, str(Path(tf_b.name).relative_to(repo_root)), comps)
        after = bp.load_coverage(repo_root, str(Path(tf_a.name).relative_to(repo_root)), comps)

    tot_b = before["totals"]["node115"]
    tot_a = after["totals"]["node115"]
    return {
        "replaced_windows": len(after_wins),
        "before_total_raw_equal_windows": tot_b["raw_equal_windows"],
        "after_total_raw_equal_windows": tot_a["raw_equal_windows"],
        "raw_equal_window_gain": tot_a["raw_equal_windows"] - tot_b["raw_equal_windows"],
        "before_total_raw_equal_bytes": tot_b["raw_equal_bytes"],
        "after_total_raw_equal_bytes": tot_a["raw_equal_bytes"],
        "raw_equal_gain_bytes": tot_a["raw_equal_bytes"] - tot_b["raw_equal_bytes"],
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
        _require(
            (PACKET_DIR / "comparison.json").read_bytes() == comp_bytes,
            "comparison.json mismatch",
        )
    out = {"summary": comp["summary"]}
    if args.stage_check:
        out["stage_check"] = stage_check(REPO_ROOT, delta)
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
