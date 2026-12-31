"""Verify RE-011-i3917-bridge-remaining-serializer-relocations for Node #115."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research/work-items/RE-011-i3917-bridge-remaining-serializer-relocations"


class TestBridgeI3917RemainingSerializerRelocations115(unittest.TestCase):
    def test_manifest_and_comparison_integrity(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3917-bridge-remaining-serializer-relocations/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'comparison.json', 'inputs.json', 'placed.bin', 'rebuild.py'])
        manifest = PACKET_DIR / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file())
        seen = set()
        for line in manifest.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            expected_sha, rel = line.split("  ", 1)
            actual_sha = hashlib.sha256((PACKET_DIR / rel).read_bytes()).hexdigest()
            self.assertEqual(actual_sha, expected_sha, f"MANIFEST mismatch for {rel}")
            seen.add(rel)
        self.assertEqual(seen, {"README.md", "comparison.json", "inputs.json", "placed.bin", "rebuild.py"})

        comp = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        self.assertEqual(comp["packet"], "RE-011-i3917-bridge-remaining-serializer-relocations")
        self.assertEqual(comp["component"], "bridge")
        self.assertEqual(comp["issue"], 3917)
        self.assertEqual(comp["target_sha256"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertNotIn("python_version", comp)

        s = comp["summary"]
        self.assertEqual(s["window_count"], 10)
        self.assertEqual(s["total_bytes"], 6995)
        self.assertEqual(s["relocations_placed"], 199)
        self.assertEqual(s["relocations_remaining"], 29)
        self.assertEqual(s["relocations_rejected"], 0)
        self.assertEqual(s["non_reloc_diffs"], 0)
        self.assertEqual(s["newly_raw_equal_windows"], 2)
        self.assertEqual(s["raw_equal_gain_bytes"], 733)
        self.assertEqual(s["after_raw_equal_bytes"], 6890)
        self.assertEqual(
            hashlib.sha256((PACKET_DIR / "placed.bin").read_bytes()).hexdigest(),
            s["placed_bin_sha256"],
        )

        # Strictly disjoint from RE-001-i3917-bridge-serialize-and-seq-raw-equal
        prev_p = ROOT / "research/work-items/RE-001-i3917-bridge-serialize-and-seq-raw-equal/comparison.json"
        if prev_p.exists():
            prev_doc = json.loads(prev_p.read_text(encoding="utf-8"))
            prev_ids = {w["id"] for w in prev_doc.get("windows", prev_doc.get("records", [])) if isinstance(w, dict) and "id" in w}
            cur_ids = {r["id"] for r in comp["records"]}
            self.assertTrue(cur_ids.isdisjoint(prev_ids), f"Overlap with serialize-and-seq: {cur_ids & prev_ids}")

    def test_rebuild_reproduces_byte_identically(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-O", str(PACKET_DIR / "rebuild.py")],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, f"rebuild.py failed:\n{proc.stdout}\n{proc.stderr}")
        self.assertIn("10 windows, 199/228 relocs placed (+733 raw-equal B -> 6890/6995 B, 2 newly 100% raw-equal), 0 diffs", proc.stdout)


if __name__ == "__main__":
    unittest.main()
