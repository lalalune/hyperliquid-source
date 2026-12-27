"""Independent verification and negative controls for RE-012 (#3927) node-runtime bound relocations."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research/work-items/RE-012-i3927-node-runtime-bound-relocations"
PACKET_REL = "research/work-items/RE-012-i3927-node-runtime-bound-relocations"
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress  # noqa: E402
import verify_packets  # noqa: E402

_SPEC = importlib.util.spec_from_file_location("node_runtime_bound_relocs_115", PACKET_DIR / "rebuild.py")
mod = importlib.util.module_from_spec(_SPEC)
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError("Failed to load RE-012-i3927-node-runtime-bound-relocations/rebuild.py")
_SPEC.loader.exec_module(mod)


class NodeRuntimeI3927BoundRelocations115Tests(unittest.TestCase):
    def test_manifest_integrity(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET_DIR / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'comparison.json', 'offline.log', 'placed.bin', 'rebuild.py'])
        entries = verify_packets.parse_manifest(PACKET_DIR / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 5)
        for expected, rel in entries:
            p = PACKET_DIR / rel
            self.assertTrue(p.is_file(), f"Missing manifest file: {rel}")
            actual = hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"Digest mismatch for {rel}")

    def test_deterministic_placement_and_negative_controls(self):
        report, placed_blob = mod.build_packet(ROOT)
        comp_bytes = (json.dumps(report, indent=2) + "\n").encode("utf-8")

        self.assertEqual(report["target_sha256"], mod.TARGET_SHA256)
        self.assertEqual(report["target_size"], mod.TARGET_SIZE)
        self.assertEqual(placed_blob, (PACKET_DIR / "placed.bin").read_bytes())
        self.assertEqual(comp_bytes, (PACKET_DIR / "comparison.json").read_bytes())

        s = report["summary"]
        self.assertEqual(s["windows_upgraded"], 24)
        self.assertEqual(s["newly_raw_equal_windows"], 24)
        self.assertEqual(s["total_bytes"], 7791)
        self.assertEqual(s["raw_equal_bytes_before"], 7004)
        self.assertEqual(s["raw_equal_bytes_after"], 7791)
        self.assertEqual(s["raw_equal_bytes_gain"], 787)
        self.assertEqual(s["relocations_placed"], 206)
        self.assertEqual(s["remaining_relocations"], 0)

        ctrl = report["negative_controls"]
        self.assertEqual(ctrl["reloc_shift_plus8_rejected"], 206)
        self.assertEqual(ctrl["body_bitflip_rejected"], 24)
        self.assertEqual(ctrl["window_start_shift_rejected"], 24)
        self.assertEqual(ctrl["disp_sign_flip_rejected"], 24)

        # Negative control: flipping a placed byte must break target digest equality
        rec0 = report["windows"][0]
        good = placed_blob[rec0["placed_offset"] : rec0["placed_offset"] + rec0["size"]]
        self.assertEqual(hashlib.sha256(good).hexdigest(), rec0["target_body_sha256"])
        bad = bytearray(good)
        bad[0] ^= 0x01
        self.assertNotEqual(hashlib.sha256(bytes(bad)).hexdigest(), rec0["target_body_sha256"])

    def test_staged_byte_progress_load_coverage_zero_overlaps(self):
        report, placed_blob = mod.build_packet(ROOT)
        comp_bytes = (json.dumps(report, indent=2) + "\n").encode("utf-8")

        bw = byte_progress.load_registry(ROOT)
        bw.pop("shards", None)
        components = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]

        rec_by_id = {r["id"]: r for r in report["windows"]}
        new_windows = []
        for w in bw["windows"]:
            if w.get("component") != "node-runtime":
                continue
            rec = rec_by_id.get(w["id"])
            if rec is None:
                new_windows.append(w)
                continue
            nw = dict(w)
            nw["evidence"] = f"{PACKET_REL}/comparison.json"
            nw["source"] = {
                "path": f"{PACKET_REL}/placed.bin",
                "encoding": "binary",
                "offset": rec["placed_offset"],
                "length": rec["size"],
                "body_sha256": rec["placed_body_sha256"],
            }
            nw["relocations"] = None
            new_windows.append(nw)
        needed_ev = set()
        for w in new_windows:
            if w.get("evidence"):
                needed_ev.add(w["evidence"])
            if isinstance(w.get("source"), dict) and w["source"].get("path"):
                needed_ev.add(w["source"]["path"])
            if isinstance(w.get("relocations"), dict) and w["relocations"].get("path"):
                needed_ev.add(w["relocations"]["path"])
        bw["windows"] = new_windows
        bw["evidence_sha256"] = {k: v for k, v in bw["evidence_sha256"].items() if k in needed_ev}
        bw["evidence_sha256"][f"{PACKET_REL}/comparison.json"] = hashlib.sha256(comp_bytes).hexdigest()
        bw["evidence_sha256"][f"{PACKET_REL}/placed.bin"] = hashlib.sha256(placed_blob).hexdigest()

        with tempfile.NamedTemporaryFile("w", suffix=".json", dir=ROOT / "work", delete=True) as tf:
            json.dump(bw, tf)
            tf.flush()
            rel_tmp = str(Path(tf.name).relative_to(ROOT))
            cov = byte_progress.load_coverage(ROOT, rel_tmp, components)

        nr_after = cov["components"]["node-runtime"]
        self.assertGreaterEqual(nr_after["raw_equal_windows"], 15)
        upgraded = [r for r in cov["windows"] if r["id"] in rec_by_id]
        self.assertEqual(len(upgraded), 24)
        self.assertTrue(all(r["raw_equal"] for r in upgraded))
        self.assertEqual(sum(r["bytes"] for r in upgraded), 7791)


if __name__ == "__main__":
    unittest.main()
