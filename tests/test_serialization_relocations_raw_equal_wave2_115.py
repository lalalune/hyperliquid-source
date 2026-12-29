"""Offline checks for RE-005-node115-serialization-relocations-raw-equal-wave2 (#3907, #3929)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-serialization-relocations-raw-equal-wave2"
NODE = ROOT / "artifacts/node/115/hl-node"


def _rebuild():
    spec = importlib.util.spec_from_file_location("re005_ser_reloc_w2_rebuild", PACKET / "rebuild.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SerializationRelocationsRawEqualWave2115(unittest.TestCase):
    def test_manifest_hashes(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-node115-serialization-relocations-raw-equal-wave2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'linked-comparison.json', 'offline.log', 'placed-code.bin', 'rebuild.py', 'specs.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, digest, rel)

    def test_specs_contain_no_raw_target_addresses_or_displacements(self):
        specs = json.loads((PACKET / "specs.json").read_text())
        for w in specs["windows"]:
            for r in w["relocations"]:
                self.assertNotIn("target_va", r)
                self.assertNotIn("disp", r)
                self.assertNotIn("addend", r)

    @unittest.skipUnless(NODE.exists(), "node #115 binary required")
    def test_blinded_zero_peeking_placement_is_100pct_raw_equal_and_rejects_controls(self):
        m = _rebuild()
        elf = NODE.read_bytes()
        all_wins = m.load_all_windows()
        specs = json.loads((PACKET / "specs.json").read_text())
        placed, summary = m.build_and_verify(specs, elf, all_wins)
        self.assertEqual(placed, (PACKET / "placed-code.bin").read_bytes())
        committed = json.loads((PACKET / "linked-comparison.json").read_text())
        self.assertEqual(summary, committed)
        self.assertGreaterEqual(summary["total_upgraded_windows"], 65)
        self.assertEqual(m.run_controls(specs, elf, all_wins, placed), 4)


if __name__ == "__main__":
    unittest.main()
