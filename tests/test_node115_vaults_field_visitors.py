"""Tests for RE-008-i3925-vaults-field-visitors (Vault field-identifier visitors, node #115)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research" / "work-items" / "RE-008-i3925-vaults-field-visitors"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sys.path.insert(0, str(REPO / "tools"))


class TestNode115VaultsFieldVisitors(unittest.TestCase):
    def test_manifest_matches_packet_files(self) -> None:
        rows = [line.split("  ", 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()]
        self.assertEqual(sorted(name for _, name in rows),
                         ["README.md", "bodies.bin", "comparison.txt", "offline.log", "register.py",
                          "verify.py", "windows.json"])
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_recorded_windows_are_complete_and_disjoint(self) -> None:
        document = json.loads((PACKET / "windows.json").read_text())
        self.assertEqual(document["target"]["sha256"], TARGET_SHA256)
        source = REPO / document["source"]["path"]
        self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(), document["source"]["sha256"])
        records = document["records"]
        self.assertEqual(len(records), 11)
        self.assertEqual(sum(r["bytes"] for r in records), 8931)
        self.assertEqual(document["totals"]["relocation_qualified_windows"], 11)
        self.assertEqual(document["totals"]["data_references"], 28)
        self.assertEqual(document["totals"]["data_references_equal"], 28)
        bodies = (PACKET / "bodies.bin").read_bytes()
        intervals = sorted((r["start"], r["end"]) for r in records)
        for (_, end), (start, _) in zip(intervals, intervals[1:]):
            self.assertLessEqual(end, start)
        for record in records:
            self.assertEqual(record["component"], "vaults")
            self.assertIn(record["record_type"], ("Vault", "SubAccountTracker"))
            self.assertTrue(record["direct_callers"])
            self.assertTrue(all(c["struct_names"] == [f"struct {record['record_type']} with {13 if record['record_type'] == 'Vault' else 2} elements"]
                                for c in record["direct_callers"]))
            self.assertTrue(record["relocation_qualified"])
            self.assertEqual(record["non_relocation_difference_offsets"], [])
            self.assertTrue(all(check["equal"] for check in record["data_references"]))
            body = bodies[record["source_offset"]:record["source_offset"] + record["bytes"]]
            self.assertEqual(hashlib.sha256(body).hexdigest(), record["source_body_sha256"])

    def test_registered_windows_match_the_packet(self) -> None:
        import vaults_registry_i3925 as vreg
        document = json.loads((PACKET / "windows.json").read_text())
        by_id = {w["id"]: w for w in vreg.load()["windows"]}
        registered = [by_id[r["id"]] for r in document["records"] if r["id"] in by_id]
        if not registered:
            self.skipTest("packet windows are not registered in this checkout")
        self.assertEqual(len(registered), 11)
        for record, window in zip(document["records"], registered):
            self.assertEqual((window["start"], window["end"]), (record["start"], record["end"]))
            self.assertEqual(window["component"], "vaults")
            self.assertEqual(window["target_body_sha256"], record["target_body_sha256"])
            if window.get("prior_candidate"):
                window = window["prior_candidate"]
            self.assertEqual(window["source"]["body_sha256"], record["source_body_sha256"])

    def test_live_rebuild_reproduces_the_packet_and_rejects_controls(self) -> None:
        proc = subprocess.run([sys.executable, str(PACKET / "verify.py"), "--self-test"], cwd=str(REPO),
                              capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
        self.assertIn("PASS: 11/11 relocation-qualified, 8931 B, 8819 raw-equal bytes, 28/28 data references equal",
                      proc.stdout)
        self.assertIn("uniqueness: 102 other same-length FDEs, 0 accepted", proc.stdout)
        self.assertIn("6/6 negative controls rejected", proc.stdout)


if __name__ == "__main__":
    unittest.main()
