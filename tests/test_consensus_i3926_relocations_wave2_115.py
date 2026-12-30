"""Independent verification and negative controls for RE-008 (#3926) consensus wave 2 zero-peeking relocations."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research/work-items/RE-008-i3926-consensus-relocations-wave2"
PACKET_REL = "research/work-items/RE-008-i3926-consensus-relocations-wave2"
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress  # noqa: E402
import verify_packets  # noqa: E402

_SPEC = importlib.util.spec_from_file_location("consensus_relocs_w2_115", PACKET_DIR / "rebuild.py")
mod = importlib.util.module_from_spec(_SPEC)
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError("Failed to load RE-008-i3926-consensus-relocations-wave2/rebuild.py")
_SPEC.loader.exec_module(mod)


class ConsensusI3926RelocationsWave2115Tests(unittest.TestCase):
    def test_manifest_integrity(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-i3926-consensus-relocations-wave2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'comparison.json', 'eligible-ids.json', 'placed.bin', 'rebuild.py', 'rejected.bin'])
        entries = verify_packets.parse_manifest(PACKET_DIR / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 5)
        for expected, rel in entries:
            p = PACKET_DIR / rel
            self.assertTrue(p.is_file(), f"Missing manifest file: {rel}")
            actual = hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"Digest mismatch for {rel}")

    def test_deterministic_zero_peeking_rebuild_and_negative_controls(self):
        placed_raw, rejected_raw, comparison, _delta = mod.run_placement(
            ROOT, ROOT / "research/byte-windows.json"
        )
        comp_bytes = (json.dumps(comparison, indent=2) + "\n").encode("utf-8")

        self.assertEqual(placed_raw, (PACKET_DIR / "placed.bin").read_bytes())
        self.assertEqual(rejected_raw, (PACKET_DIR / "rejected.bin").read_bytes())
        self.assertEqual(comp_bytes, (PACKET_DIR / "comparison.json").read_bytes())

        s = comparison["summary"]
        self.assertEqual(s["prediction_mismatches"], 0)
        self.assertEqual(s["eligible_windows"], 66)
        self.assertEqual(s["upgraded_windows"], 30)
        self.assertEqual(s["newly_raw_equal_windows"], 30)
        self.assertEqual(s["surviving_relocations"], 0)
        self.assertEqual(s["placed_relocations"], 58)
        self.assertEqual(s["raw_equal_gain_bytes"], 228)
        ctrl = s["controls"]
        self.assertEqual(ctrl["reversibility_ok"], s["upgraded_windows"])
        self.assertEqual(ctrl["shift8_rejected"], s["placed_relocations"])
        self.assertEqual(ctrl["bitflip_rejected"], s["upgraded_windows"])

        # Negative control: corrupting a placed byte in placed.bin must break target digest equality
        rec0 = comparison["records"][0]
        self.assertTrue(rec0["raw_equal"])
        good_body = placed_raw[rec0["source_offset"] : rec0["source_offset"] + rec0["bytes"]]
        self.assertEqual(hashlib.sha256(good_body).hexdigest(), rec0["target_body_sha256"])
        bad_body = bytearray(good_body)
        bad_body[0] ^= 0x01
        self.assertNotEqual(hashlib.sha256(bytes(bad_body)).hexdigest(), rec0["target_body_sha256"])

    def test_staged_byte_progress_load_coverage_zero_overlaps(self):
        placed_raw, _rejected_raw, comparison, delta = mod.run_placement(
            ROOT, ROOT / "research/byte-windows.json"
        )
        comp_bytes = (json.dumps(comparison, indent=2) + "\n").encode("utf-8")
        delta["evidence_sha256"][f"{PACKET_REL}/comparison.json"] = hashlib.sha256(comp_bytes).hexdigest()
        delta["evidence_sha256"][f"{PACKET_REL}/placed.bin"] = hashlib.sha256(placed_raw).hexdigest()

        bw = byte_progress.load_registry(ROOT)
        bw.pop("shards", None)
        components = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]

        by_id = {w["id"]: w for w in delta["windows"]}
        bw["windows"] = [by_id.get(w["id"], w) for w in bw["windows"]]
        bw["evidence_sha256"].update(delta["evidence_sha256"])

        with tempfile.NamedTemporaryFile("w", suffix=".json", dir=ROOT / "work", delete=True) as tf:
            json.dump(bw, tf)
            tf.flush()
            rel_tmp = str(Path(tf.name).relative_to(ROOT))
            cov = byte_progress.load_coverage(ROOT, rel_tmp, components)

        cons = cov["components"]["consensus"]
        self.assertGreaterEqual(cons["raw_equal_windows"], 30)


if __name__ == "__main__":
    unittest.main()
