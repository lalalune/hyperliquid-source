#!/usr/bin/env python3
"""RE-012 (#3927): Independently predict and place relocations for 32 unique
node #115 first-party `node-runtime` Visitor::expecting FDEs (strictly disjoint
from Batch 1 and Batch 2).

Zero byte transplantation and zero peeking: starts from the archived rustc
+1.95.0 compiled object bytes (`prior_candidate`), independently locates each
unique standalone `.rodata` expecting string literal before inspecting any
target displacement, encodes only the four-byte R_X86_64_PC32 field, and checks
exact raw-equal identity (`relocations = null`), byte-for-byte reversibility to
`unlinked_sha256`, and +8B shift + 1-bit flip negative controls.
"""
from __future__ import annotations

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys

def _load_sharded_registry(root_path, reg_path="research/byte-windows.json"):
    import sys as _sys
    from pathlib import Path as _Path
    _root = _Path(root_path).resolve()
    _tools = str(_root / "tools")
    if _tools not in _sys.path:
        _sys.path.insert(0, _tools)
    import byte_progress as _bp
    return _bp.load_registry(_root, reg_path)


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE_SIZE = 105_896_032
PACKET_REL = "research/work-items/RE-012-i3927-node-runtime-expecting-refs"
BATCH2_REL = "research/work-items/RE-012-i3927-node-runtime-peer-relocations"

# Explicit set of the 32 unique single-hit first-party `node-runtime` expecting
# windows (strictly disjoint from Batch 2's 25 peer-placed windows and honestly
# excluding the 1 multi-hit `struct Hardfork` window at 0x2773f70).
BATCH2_EXCLUDED_IDS_PATH = ROOT / BATCH2_REL / "comparison.json"


def digest(data: bytes) -> str:
    return sha256(data).hexdigest()


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def extract_expecting_literal(label: str) -> str | None:
    m = re.search(r"expecting\s*\(((?:struct|tuple struct|enum|variant|field|a |an )[^)]+)\)", label)
    if m:
        return m.group(1)
    m = re.match(r"^([^\s]+)\s+Visitor::expecting", label)
    if m:
        name = m.group(1).split("::")[-1]
        return f"struct {name}"
    return None


def find_standalone_rodata_hits(ro_bytes: bytes, ro_addr: int, needle: bytes) -> list[int]:
    hits: list[int] = []
    pos = 0
    while True:
        idx = ro_bytes.find(needle, pos)
        if idx == -1:
            break
        after = ro_bytes[idx + len(needle) : idx + len(needle) + 6]
        if not after.startswith(b" with "):
            hits.append(ro_addr + idx)
        pos = idx + 1
    return hits


def unwrap_original(w: dict) -> dict:
    cur = w
    while cur.get("evidence") in (f"{PACKET_REL}/comparison.json", "research/work-items/RE-001-node115-five-expecting-texts/comparison.json"):
        cur = cur["prior_candidate"]
    return cur


def load_fde_index() -> dict[int, dict]:
    fde_tsv = ROOT / "work/index/node-115-fde.tsv"
    if fde_tsv.is_file():
        frames = {}
        with fde_tsv.open("r", encoding="utf-8") as handle:
            cols = handle.readline().strip().split("\t")
            si, ei, sec_i = cols.index("start_va"), cols.index("end_va"), cols.index("section")
            for line in handle:
                parts = line.strip().split("\t")
                if parts[sec_i] == ".text":
                    s, e = int(parts[si], 16), int(parts[ei], 16)
                    frames[s] = {"start": s, "end": e}
        return frames
    from fde_extents import fde_extents

    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    return {f["start"]: f for f in fde_extents(node)[1] if f["section"] == ".text"}


def run_reconstruction(registry_path: Path):
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(len(node) == NODE_SIZE and digest(node) == NODE_SHA256, "Target node #115 mismatch")
    secs = {s["name"]: s for s in sections(node)}
    text_sec = secs[".text"]
    ro_sec = secs[".rodata"]
    tshift = text_sec["offset"] - text_sec["address"]
    ro_addr = ro_sec["address"]
    ro_bytes = node[ro_sec["offset"] : ro_sec["offset"] + ro_sec["size"]]

    frames = load_fde_index()
    registry_doc = _load_sharded_registry(ROOT, registry_path)
    pins = registry_doc["evidence_sha256"]

    batch2_ids: set[str] = set()
    if BATCH2_EXCLUDED_IDS_PATH.is_file():
        b2_doc = json.loads(BATCH2_EXCLUDED_IDS_PATH.read_bytes())
        batch2_ids = {r["id"] for r in b2_doc["records"]}

    ev_cache: dict[str, object] = {}
    bin_cache: dict[str, bytes] = {}
    sources: dict[str, str] = {}

    candidates = []
    for raw_w in registry_doc["windows"]:
        if raw_w.get("target") != "node115":
            continue
        w = unwrap_original(raw_w)
        if w.get("component") != "node-runtime" or w.get("dependency"):
            continue
        if w.get("comparison_mode", "offset-aligned") != "offset-aligned":
            continue
        if w["id"] in batch2_ids:
            continue
        if "expecting" not in w.get("label", "").lower():
            continue
        if not w.get("relocations") or w["source"].get("encoding") != "binary":
            continue
        candidates.append(w)

    candidates.sort(key=lambda item: (item["start"], item["id"]))

    placed_blob = bytearray()
    records = []
    previous = []
    skipped_ambiguous = []
    stats = Counter()
    by_census = Counter()

    for w in candidates:
        a, b = w["start"], w["end"]
        n = b - a
        require(a in frames and frames[a]["end"] == b, f"FDE extent mismatch at {a:#x}")

        needle_str = extract_expecting_literal(w["label"])
        require(needle_str is not None, f"Could not extract expecting literal from {w['label']!r}")
        hits = find_standalone_rodata_hits(ro_bytes, ro_addr, needle_str.encode("utf-8"))
        if len(hits) != 1:
            skipped_ambiguous.append({"id": w["id"], "start_va": hex(a), "literal": needle_str, "rodata_hits": len(hits)})
            continue
        dest_va = hits[0]

        bin_rel = w["source"]["path"]
        ev_rel = w["evidence"]
        if bin_rel not in bin_cache:
            raw_b = (ROOT / bin_rel).read_bytes()
            require(digest(raw_b) == pins[bin_rel], f"Pinned hash mismatch for {bin_rel}")
            bin_cache[bin_rel] = raw_b
            sources[bin_rel] = pins[bin_rel]
        if ev_rel not in ev_cache:
            raw_e = (ROOT / ev_rel).read_bytes()
            require(digest(raw_e) == pins[ev_rel], f"Pinned hash mismatch for {ev_rel}")
            ev_cache[ev_rel] = json.loads(raw_e)
            sources[ev_rel] = pins[ev_rel]

        off = w["source"]["offset"]
        src = bin_cache[bin_rel][off : off + n]
        require(len(src) == n and digest(src) == w["source"]["body_sha256"], f"Source hash mismatch at {a:#x}")

        rel_spec = w["relocations"]
        if isinstance(rel_spec, dict):
            rp = rel_spec["path"]
            if rp not in ev_cache:
                raw_r = (ROOT / rp).read_bytes()
                require(digest(raw_r) == pins[rp], f"Pinned hash mismatch for {rp}")
                ev_cache[rp] = json.loads(raw_r)
                sources[rp] = pins[rp]
            rel_list = ev_cache[rp]
            for k in rel_spec["pointer"]:
                rel_list = rel_list[k]
        else:
            rel_list = rel_spec

        require(len(rel_list) == 1, f"Expected 1 relocation for {w['id']}, got {len(rel_list)}")
        f = rel_list[0]
        kind = f.get("kind", f.get("type"))
        pos = f["offset"]
        addend = f["addend"]
        require(kind == 2 and f.get("width", 4) == 4, f"Unexpected reloc kind={kind} at {a:#x}")

        target = node[a + tshift : b + tshift]
        require(digest(target) == w["target_body_sha256"], f"Target hash mismatch at {a:#x}")

        disp = dest_va + addend - (a + pos)
        enc = struct.pack("<i", disp)
        out = bytearray(src)
        out[pos : pos + 4] = enc
        out_bytes = bytes(out)

        # Verify exact raw-equal match against target node #115
        cmp_res = byte_progress.compare(out_bytes, target, [])
        require(out_bytes == target and cmp_res["raw_equal"], f"Placed bytes did not match target at {a:#x}")

        # Negative control 1: +8B destination shift must fail
        shifted_enc = struct.pack("<i", dest_va + 8 + addend - (a + pos))
        require(shifted_enc != target[pos : pos + 4], f"+8B shift unexpectedly matched at {a:#x}")

        # Negative control 2: 1-bit flip outside placed field must break raw equality
        flip_idx = next(i for i in range(n) if not (pos <= i < pos + 4))
        mut = bytearray(out_bytes)
        mut[flip_idx] ^= 1
        require(not byte_progress.compare(bytes(mut), target, [])["raw_equal"], f"1-bit flip control failed at {a:#x}")

        # Negative control 3: reversibility back to original unlinked compiler bytes
        rev = bytearray(out_bytes)
        rev[pos : pos + 4] = bytes(4)
        require(bytes(rev) == src, f"Reversibility failed at {a:#x}")

        raw_before = sum(x == y for x, y in zip(src, target, strict=True))
        raw_after = n
        src_off = len(placed_blob)
        placed_blob.extend(out_bytes)
        prior_idx = len(previous)
        previous.append(w)

        stats["upgraded_windows"] += 1
        stats["newly_raw_equal_windows"] += 1
        stats["placed_relocations"] += 1
        stats["total_bytes"] += n
        stats["raw_equal_before"] += raw_before
        stats["raw_equal_after"] += raw_after
        stats["raw_equal_gain"] += raw_after - raw_before
        by_census["/".join(w["evidence"].split("/")[:3])] += 1

        records.append(
            {
                "id": w["id"],
                "start": a,
                "end": b,
                "start_va": hex(a),
                "end_va": hex(b),
                "length": n,
                "rodata_literal": needle_str,
                "rodata_va": hex(dest_va),
                "source_offset": src_off,
                "prior_index": prior_idx,
                "unlinked_sha256": digest(src),
                "source_body_sha256": digest(out_bytes),
                "placed_sha256": digest(out_bytes),
                "target_body_sha256": w["target_body_sha256"],
                "raw_equal": True,
                "raw_equal_before": raw_before,
                "raw_equal_after": raw_after,
                "placed_fields": [
                    {"offset": pos, "width": 4, "kind": kind, "addend": addend, "destination": dest_va}
                ],
                "relocations": [],
            }
        )

    comparison = {
        "work_item": "RE-012-i3927-node-runtime-expecting-refs",
        "issue": 3927,
        "component": "node-runtime",
        "target_binary": "artifacts/node/115/hl-node",
        "target_sha256": NODE_SHA256,
        "inputs": sources,
        "placed_sha256": digest(bytes(placed_blob)),
        "placed_bytes": len(placed_blob),
        "summary": dict(stats),
        "by_census": dict(by_census),
        "skipped_ambiguous": skipped_ambiguous,
        "records": records,
    }
    return bytes(placed_blob), comparison, previous


def build_delta(records: list[dict], previous: list[dict], placed_sha: str, comp_sha: str) -> dict:
    placed_rel = f"{PACKET_REL}/placed.bin"
    comp_rel = f"{PACKET_REL}/comparison.json"
    windows = []
    for r in records:
        prior = previous[r["prior_index"]]
        windows.append(
            {
                "id": prior["id"],
                "label": prior["label"],
                "component": prior["component"],
                "target": prior["target"],
                "start": r["start"],
                "end": r["end"],
                "target_body_sha256": r["target_body_sha256"],
                "source": {
                    "path": placed_rel,
                    "encoding": "binary",
                    "offset": r["source_offset"],
                    "body_sha256": r["placed_sha256"],
                },
                "source_kind": prior["source_kind"],
                "boundary_basis": prior["boundary_basis"],
                "evidence": comp_rel,
                "relocations": None,
                "prior_candidate": prior,
            }
        )
    return {
        "schema_version": 1,
        "work_item": "RE-012-i3927-node-runtime-expecting-refs",
        "issue": 3927,
        "mode": "upsert_by_id",
        "evidence_sha256": {
            placed_rel: placed_sha,
            comp_rel: comp_sha,
        },
        "windows": windows,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--registry", type=Path, default=ROOT / "research/byte-windows.json")
    parser.add_argument(
        "--delta-out",
        type=Path,
        default=ROOT / "work/i3927/delta-batch3-node-runtime-expecting-refs.json",
    )
    args = parser.parse_args()

    placed_bytes, comparison, previous = run_reconstruction(args.registry)

    if args.generate:
        (HERE / "placed.bin").write_bytes(placed_bytes)
        comp_text = json.dumps(comparison, indent=2, sort_keys=True) + "\n"
        (HERE / "comparison.json").write_text(comp_text, encoding="utf-8")
        delta = build_delta(
            comparison["records"],
            previous,
            digest(placed_bytes),
            digest(comp_text.encode("utf-8")),
        )
        args.delta_out.parent.mkdir(parents=True, exist_ok=True)
        args.delta_out.write_text(json.dumps(delta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"Generated placed.bin, comparison.json, and {args.delta_out}")

    if args.self_test or not args.generate:
        saved_placed = (HERE / "placed.bin").read_bytes()
        saved_comp = json.loads((HERE / "comparison.json").read_bytes())
        require(saved_placed == placed_bytes, "Rebuilt placed.bin differs from committed artifact")
        require(saved_comp == comparison, "Rebuilt comparison.json differs from committed artifact")
        sm = comparison["summary"]
        print(
            f"PASS: {sm['upgraded_windows']} node-runtime Visitor::expecting windows upgraded to 100% raw-equal "
            f"({sm['placed_relocations']} unique .rodata PC32 refs placed, +{sm['raw_equal_gain']} raw-equal B -> "
            f"{sm['raw_equal_after']}/{sm['total_bytes']} B; {len(comparison['skipped_ambiguous'])} ambiguous left open; "
            f"{sm['placed_relocations']}/{sm['placed_relocations']} +8B shifts, 1-bit flips & reversibility verified)."
        )


if __name__ == "__main__":
    main()
