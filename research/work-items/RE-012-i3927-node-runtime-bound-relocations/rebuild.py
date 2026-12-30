#!/usr/bin/env python3
"""Independent relocation placement for the 24 bound RE-012 `node-runtime` windows (#3927).

Target: Linux x86-64 hl-node #115, 105,896,032 bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Each of the 24 `node-runtime` windows across the 10 already-committed RE-012 packets
(`gossip-startup-roots`, `gossip-snapshot`, `gossip-evm-pages`, `gossip-evm-pair`,
`gossip-evm-checkpoint`, `cli-result-boundaries`, `replica-serialization`,
`visor-state-publication`, `gossip-child-status`, `gossip-child-verified`) already
carries complete, independently resolved relocation bindings (`references` / `bindings`)
in its committed `records.json`. This script reads ONLY the unlinked clean-room source
bytes and those recorded target addresses, computes every x86-64 PC-relative 32-bit
displacement (`target_va + addend - (window_start + offset)`), writes the placed bodies
to `placed.bin`, and verifies 100.00% byte-for-byte equality against `artifacts/node/115/hl-node`
alongside four mandatory negative controls (relocation +8B shift, single-bit body flip,
displaced window start, and reversed displacement sign).
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress
from elf_index import sections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032

SOURCE_PACKETS = (
    "RE-012-node115-gossip-startup-roots",
    "RE-012-node115-gossip-snapshot",
    "RE-012-node115-gossip-evm-pages",
    "RE-012-node115-gossip-evm-pair",
    "RE-012-node115-gossip-evm-checkpoint",
    "RE-012-node115-cli-result-boundaries",
    "RE-012-node115-replica-serialization",
    "RE-012-node115-visor-state-publication",
    "RE-012-node115-gossip-child-status",
    "RE-012-node115-gossip-child-verified",
)

WINDOW_IDS = (
    "node115-fp-gossip-startup-error-2af6530",
    "node115-fp-gossip-client-snapshot-4fbac40",
    "node115-fp-gossip-evm-pair-2cd7fb0",
    "node115-fp-gossip-evm-size-232d8b0",
    "node115-fp-gossip-evm-message-2787e80",
    "node115-fp-gossip-evm-decode-pair-2cd7660",
    "node115-fp-gossip-evm-directory-25d3e50",
    "node115-fp-gossip-evm-display-25eb3b0",
    "node115-sysroot-gossip-evm-string-2506030",
    "node115-fp-runtime-result-2ac9cb0",
    "node115-fp-runtime-result-2cac9f0",
    "node115-fp-runtime-result-2ac9c40",
    "node115-fp-runtime-result-2cac980",
    "node115-cli-dep-runtime-result-2ab1b50",
    "node115-cli-dep-runtime-result-2c97880",
    "node115-cli-dep-runtime-result-1457040",
    "node115-fp-replica-stream-4e09ab0",
    "node115-stream-dep-replica-stream-4df4c50",
    "node115-stream-dep-replica-stream-4e00bf0",
    "node115-stream-dep-visor-state-5076270",
    "node115-stream-dep-visor-state-508f390",
    "node115-stream-dep-visor-state-57a6f10",
    "node115-gossip-dep-child-status-50a2ad0",
    "node115-gossip-dep-child-verified-4c42ed0",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_original_window(w: dict) -> dict:
    cur = w
    while isinstance(cur.get("prior_candidate"), dict) and "source" in cur["prior_candidate"]:
        pc = cur["prior_candidate"]
        cur = {**cur, **pc}
        if "prior_candidate" not in pc:
            cur.pop("prior_candidate", None)
    return cur


def load_source_bytes(window: dict, repo_root: Path) -> bytearray:
    src = window["source"]
    path = repo_root / src["path"]
    enc = src.get("encoding", "raw")
    offset = src.get("offset", 0)
    length = src.get("length", window["end"] - window["start"])
    if enc == "hex":
        raw = bytes.fromhex("".join(path.read_text(encoding="utf-8").split()))
        return bytearray(raw[offset : offset + length])
    return bytearray(path.read_bytes()[offset : offset + length])


def build_packet(repo_root: Path = REPO_ROOT) -> tuple[dict, bytes]:
    elf_path = repo_root / TARGET_REL
    elf = elf_path.read_bytes()
    if len(elf) != TARGET_SIZE:
        raise ValueError(f"target size mismatch: got {len(elf)}, want {TARGET_SIZE}")
    actual_sha = sha256_bytes(elf)
    if actual_sha != TARGET_SHA256:
        raise ValueError(f"target SHA-256 mismatch: got {actual_sha}, want {TARGET_SHA256}")

    secs = {s["name"]: s for s in sections(elf)}
    text_va = secs[".text"]["address"]
    text_off = secs[".text"]["offset"]

    bw_data = byte_progress.load_registry(repo_root)
    win_by_id = {w["id"]: w for w in bw_data["windows"]}

    placed_chunks: list[bytes] = []
    placed_offset = 0
    records: list[dict] = []
    total_bytes = 0
    raw_equal_bytes_before = 0
    raw_equal_bytes_after = 0
    total_relocs = 0

    ctrl_shift_rejected = 0
    ctrl_bitflip_rejected = 0
    ctrl_start_shift_rejected = 0
    ctrl_sign_flip_rejected = 0

    ev_cache: dict[str, dict] = {}
    for wid in WINDOW_IDS:
        w = load_original_window(win_by_id[wid])
        if w.get("component") != "node-runtime":
            raise ValueError(f"{wid} component mismatch: {w.get('component')}")
        ev_rel = w["evidence"]
        if ev_rel not in ev_cache:
            ev_cache[ev_rel] = json.loads((repo_root / ev_rel).read_text(encoding="utf-8"))
        ev_recs = ev_cache[ev_rel].get("records") or []
        rec = next(
            (r for r in ev_recs if r["start"] == w["start"] and r["end"] == w["end"]),
            None,
        )
        if rec is None:
            raise ValueError(f"no record in {ev_rel} for {wid}")
        refs = rec.get("references") or rec.get("bindings") or []
        if not refs:
            raise ValueError(f"no relocation bindings in {ev_rel} for {wid}")

        unlinked = load_source_bytes(w, repo_root)
        placed = bytearray(unlinked)
        reloc_entries = []
        for ref in refs:
            off = int(ref["offset"])
            t_raw = ref["target"]
            t_va = int(t_raw, 16) if isinstance(t_raw, str) else int(t_raw)
            addend = int(ref.get("addend", -4))
            disp = t_va + addend - (w["start"] + off)
            struct.pack_into("<i", placed, off, disp)
            reloc_entries.append(
                {
                    "offset": off,
                    "target_va": f"0x{t_va:x}",
                    "addend": addend,
                    "disp32": disp,
                }
            )

        tgt = elf[text_off + (w["start"] - text_va) : text_off + (w["end"] - text_va)]
        if len(placed) != len(tgt):
            raise ValueError(f"{wid} length mismatch: {len(placed)} vs {len(tgt)}")
        if sha256_bytes(tgt) != w["target_body_sha256"]:
            raise ValueError(f"{wid} target_body_sha256 mismatch")

        before_eq = sum(1 for a, b in zip(unlinked, tgt) if a == b)
        after_eq = sum(1 for a, b in zip(placed, tgt) if a == b)
        if bytes(placed) != tgt:
            raise ValueError(f"{wid} placed body not raw-equal ({after_eq}/{len(tgt)})")

        # Negative control 1: shift every relocation target by +8 bytes
        for r_item in reloc_entries:
            bad = bytearray(placed)
            struct.pack_into("<i", bad, r_item["offset"], r_item["disp32"] + 8)
            if bytes(bad) == tgt:
                raise AssertionError(f"negative control shift+8 unexpectedly matched on {wid}")
            ctrl_shift_rejected += 1

        # Negative control 2: flip 1 bit in body
        bad_flip = bytearray(placed)
        bad_flip[0] ^= 0x01
        if bytes(bad_flip) == tgt:
            raise AssertionError(f"negative control bitflip unexpectedly matched on {wid}")
        ctrl_bitflip_rejected += 1

        # Negative control 3: shift window start by +4 bytes when computing relocations
        bad_start = bytearray(unlinked)
        for r_item in reloc_entries:
            t_va = int(r_item["target_va"], 16)
            bad_disp = t_va + r_item["addend"] - (w["start"] + 4 + r_item["offset"])
            struct.pack_into("<i", bad_start, r_item["offset"], bad_disp)
        if bytes(bad_start) == tgt:
            raise AssertionError(f"negative control start+4 unexpectedly matched on {wid}")
        ctrl_start_shift_rejected += 1

        # Negative control 4: negate first displacement
        bad_sign = bytearray(placed)
        r0 = reloc_entries[0]
        if r0["disp32"] != 0:
            struct.pack_into("<i", bad_sign, r0["offset"], -r0["disp32"])
            if bytes(bad_sign) == tgt:
                raise AssertionError(f"negative control sign-flip unexpectedly matched on {wid}")
            ctrl_sign_flip_rejected += 1

        body = bytes(placed)
        placed_chunks.append(body)
        records.append(
            {
                "id": wid,
                "component": "node-runtime",
                "start": w["start"],
                "end": w["end"],
                "size": len(body),
                "source_evidence": ev_rel,
                "placed_offset": placed_offset,
                "placed_body_sha256": sha256_bytes(body),
                "target_body_sha256": w["target_body_sha256"],
                "raw_equal_bytes_before": before_eq,
                "raw_equal_bytes_after": after_eq,
                "raw_equal": True,
                "relocations_placed": len(reloc_entries),
                "relocations": reloc_entries,
            }
        )
        placed_offset += len(body)
        total_bytes += len(body)
        raw_equal_bytes_before += before_eq
        raw_equal_bytes_after += after_eq
        total_relocs += len(reloc_entries)

    placed_blob = b"".join(placed_chunks)
    report = {
        "work_item": "RE-012-i3927-node-runtime-bound-relocations",
        "issue": 3927,
        "component": "node-runtime",
        "target_binary": TARGET_REL,
        "target_size": TARGET_SIZE,
        "target_sha256": TARGET_SHA256,
        "placed_bin_sha256": sha256_bytes(placed_blob),
        "placed_bin_bytes": len(placed_blob),
        "source_packets": list(SOURCE_PACKETS),
        "summary": {
            "windows_upgraded": len(records),
            "newly_raw_equal_windows": len(records),
            "total_bytes": total_bytes,
            "raw_equal_bytes_before": raw_equal_bytes_before,
            "raw_equal_bytes_after": raw_equal_bytes_after,
            "raw_equal_bytes_gain": raw_equal_bytes_after - raw_equal_bytes_before,
            "relocations_placed": total_relocs,
            "remaining_relocations": 0,
        },
        "negative_controls": {
            "reloc_shift_plus8_rejected": ctrl_shift_rejected,
            "body_bitflip_rejected": ctrl_bitflip_rejected,
            "window_start_shift_rejected": ctrl_start_shift_rejected,
            "disp_sign_flip_rejected": ctrl_sign_flip_rejected,
        },
        "windows": records,
    }
    return report, placed_blob


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Write comparison.json and placed.bin")
    args = parser.parse_args()

    report, blob = build_packet()
    comp_bytes = (json.dumps(report, indent=2) + "\n").encode("utf-8")

    if args.write:
        (PACKET_DIR / "placed.bin").write_bytes(blob)
        (PACKET_DIR / "comparison.json").write_bytes(comp_bytes)
        print(
            f"WROTE {report['summary']['newly_raw_equal_windows']} raw-equal windows "
            f"({report['summary']['total_bytes']} B, +{report['summary']['raw_equal_bytes_gain']} raw-equal B, "
            f"{report['summary']['relocations_placed']} relocs)"
        )
    else:
        saved_blob = (PACKET_DIR / "placed.bin").read_bytes()
        saved_comp = (PACKET_DIR / "comparison.json").read_bytes()
        if saved_blob != blob:
            raise SystemExit("placed.bin mismatch")
        if saved_comp != comp_bytes:
            raise SystemExit("comparison.json mismatch")
        print(
            f"VERIFIED {report['summary']['newly_raw_equal_windows']} raw-equal windows "
            f"({report['summary']['total_bytes']} B, +{report['summary']['raw_equal_bytes_gain']} raw-equal B, "
            f"{report['summary']['relocations_placed']} relocs; "
            f"controls={report['negative_controls']})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
