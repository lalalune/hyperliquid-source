"""Tests for RE-008-i3925-alt-vaults-field-placement (raw-equal Vault field matchers, node #115)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research" / "work-items" / "RE-008-i3925-alt-vaults-field-placement"
sys.path.insert(0, str(REPO / "tools"))


class TestNode115VaultsFieldPlacement(unittest.TestCase):
    def test_manifest(self) -> None:
        rows = [line.split("  ", 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()]
        self.assertEqual(sorted(n for _, n in rows),
                         ["README.md", "linked.bin", "offline.log", "records.json", "replay.py"])
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_linked_bodies_equal_target(self) -> None:
        report = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(report["stats"]["windows"], 8)
        self.assertEqual(report["stats"]["bytes"], 7842)
        self.assertEqual(report["stats"]["gain"], 112)
        self.assertEqual(report["stats"]["placed"], {"switch": 8, "simd": 20})
        linked = (PACKET / "linked.bin").read_bytes()
        target = (REPO / "artifacts/node/115/hl-node").read_bytes()
        for r in report["records"]:
            body = linked[r["source"]["offset"]:r["source"]["offset"] + r["end"] - r["start"]]
            self.assertEqual(body, target[r["start"] - 0x1000:r["end"] - 0x1000])
            self.assertTrue(all(f["hits"] == 1 for f in r["fields"] if f["kind"] == "switch"))

    def test_registered_windows_are_raw_equal(self) -> None:
        import vaults_registry_i3925 as vreg
        report = json.loads((PACKET / "records.json").read_text())
        by_id = {w["id"]: w for w in vreg.load()["windows"]}
        for r in report["records"]:
            w = by_id[r["id"]]
            self.assertIsNone(w["relocations"])
            self.assertEqual(w["evidence"], str((PACKET / "records.json").relative_to(REPO)))
            self.assertEqual(w["prior_candidate"]["evidence"],
                             "research/work-items/RE-008-i3925-vaults-field-visitors/windows.json")

    def test_replay_reproduces(self) -> None:
        proc = subprocess.run([sys.executable, str(PACKET / "replay.py")], cwd=str(REPO),
                              capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn('{"windows": 8, "bytes": 7842, "gain": 112, "placed": {"switch": 8, "simd": 20}}', proc.stdout)
        self.assertIn("All field shifts and opcode mutations rejected", proc.stdout)


if __name__ == "__main__":
    unittest.main()
