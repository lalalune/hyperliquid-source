"""Independent verification and negative controls for RE-012 (#3927) node-runtime wave2 zero-peeking relocations."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research/work-items/RE-012-i3927-node-runtime-relocations-wave2"
PACKET_REL = "research/work-items/RE-012-i3927-node-runtime-relocations-wave2"
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]

import byte_progress  # noqa: E402
import verify_packets  # noqa: E402
from replaced_rows import earlier_registry  # noqa: E402

_SPEC = importlib.util.spec_from_file_location("node_runtime_wave2_relocs_115", PACKET_DIR / "rebuild.py")
mod = importlib.util.module_from_spec(_SPEC)
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError("Failed to load RE-012-i3927-node-runtime-relocations-wave2/rebuild.py")
_SPEC.loader.exec_module(mod)


def placement():
    """The rebuild from the rows this packet started from; later packets have improved many of them."""
    with earlier_registry(ROOT, PACKET_DIR.name) as registry:
        return mod.run_placement(ROOT, registry)


class NodeRuntimeI3927RelocationsWave2115Tests(unittest.TestCase):
    def test_manifest_integrity(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3927-node-runtime-relocations-wave2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'comparison.json', 'placed.bin', 'rebuild.py', 'rejected.bin'])
        entries = verify_packets.parse_manifest(PACKET_DIR / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 5)
        for expected, rel in entries:
            p = PACKET_DIR / rel
            self.assertTrue(p.is_file(), f"Missing manifest file: {rel}")
            actual = hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"Digest mismatch for {rel}")

    def test_deterministic_zero_peeking_rebuild_and_negative_controls(self):
        placed_raw, rejected_raw, comparison, _delta = placement()
        comp_bytes = (json.dumps(comparison, indent=2) + "\n").encode("utf-8")

        self.assertEqual(placed_raw, (PACKET_DIR / "placed.bin").read_bytes())
        self.assertEqual(rejected_raw, (PACKET_DIR / "rejected.bin").read_bytes())
        self.assertEqual(comp_bytes, (PACKET_DIR / "comparison.json").read_bytes())

        t = comparison["totals"]
        self.assertEqual(t["rejected_relocations"], 0)
        self.assertEqual(t["eligible_windows"], 23)
        self.assertEqual(t["upgraded_windows"], 18)
        self.assertEqual(t["untouched_windows"], 5)
        self.assertEqual(t["full_raw_equal_windows"], 5)
        self.assertEqual(t["full_raw_equal_bytes"], 618)
        self.assertEqual(t["accepted_relocations"], 102)
        self.assertEqual(t["raw_equal_gain_bytes"], 383)
        self.assertEqual(t["shift8_controls_rejected"], t["shift8_controls_tested"])
        self.assertEqual(t["jt_shift4_controls_rejected"], t["jt_shift4_controls_tested"])
        self.assertEqual(t["bitflip_controls_rejected"], t["bitflip_controls_tested"])
        self.assertEqual(t["reversibility_verified"], t["upgraded_windows"])

        # Negative control: flipping a placed byte on a newly raw-equal window breaks target SHA-256
        rec0 = next(r for r in comparison["records"] if r["raw_equal"])
        good_body = placed_raw[rec0["source_offset"] : rec0["source_offset"] + rec0["bytes"]]
        self.assertEqual(hashlib.sha256(good_body).hexdigest(), rec0["target_body_sha256"])
        bad_body = bytearray(good_body)
        bad_body[0] ^= 0x01
        self.assertNotEqual(hashlib.sha256(bytes(bad_body)).hexdigest(), rec0["target_body_sha256"])

    def test_staged_byte_progress_load_coverage_zero_overlaps(self):
        placed_raw, _rejected_raw, comparison, delta = placement()
        comp_bytes = (json.dumps(comparison, indent=2) + "\n").encode("utf-8")
        delta["evidence_sha256"][f"{PACKET_REL}/comparison.json"] = hashlib.sha256(comp_bytes).hexdigest()
        delta["evidence_sha256"][f"{PACKET_REL}/placed.bin"] = hashlib.sha256(placed_raw).hexdigest()

        bw = byte_progress.load_registry(ROOT)
        bw.pop("shards", None)
        components = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]

        by_id = {w["id"]: w for w in delta["windows"]}
        nr_wins = [by_id.get(w["id"], w) for w in bw["windows"] if w.get("component") == "node-runtime"]
        needed_ev = set()
        for w in nr_wins:
            if w.get("evidence"):
                needed_ev.add(w["evidence"])
            if isinstance(w.get("source"), dict) and w["source"].get("path"):
                needed_ev.add(w["source"]["path"])
            if isinstance(w.get("relocations"), dict) and w["relocations"].get("path"):
                needed_ev.add(w["relocations"]["path"])
        bw["windows"] = nr_wins
        bw["evidence_sha256"] = {k: v for k, v in bw["evidence_sha256"].items() if k in needed_ev}
        bw["evidence_sha256"].update(delta["evidence_sha256"])

        with tempfile.NamedTemporaryFile("w", suffix=".json", dir=ROOT / "work", delete=True) as tf:
            json.dump(bw, tf)
            tf.flush()
            rel_tmp = str(Path(tf.name).relative_to(ROOT))
            cov = byte_progress.load_coverage(ROOT, rel_tmp, components)

        nr = cov["components"]["node-runtime"]
        self.assertGreaterEqual(nr["raw_equal_windows"], 7)
        self.assertGreaterEqual(nr["raw_equal_bytes"], 20_630)


if __name__ == "__main__":
    unittest.main()
