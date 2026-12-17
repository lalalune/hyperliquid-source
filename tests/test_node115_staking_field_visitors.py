"""Tests for RE-008-node115-staking-state-field-visitors (staking field-identifier visitors, node #115)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import os
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research" / "work-items" / "RE-008-node115-staking-state-field-visitors"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class TestNode115StakingFieldVisitors(unittest.TestCase):
    def test_manifest_matches_packet_files(self) -> None:
        rows = [line.split("  ", 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()]
        self.assertEqual(sorted(name for _, name in rows),
                         ["README.md", "bodies.bin", "comparison.txt", "register.py", "verify.py", "windows.json"])
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_recorded_windows_are_complete_and_disjoint(self) -> None:
        document = json.loads((PACKET / "windows.json").read_text())
        self.assertEqual(document["target"]["sha256"], TARGET_SHA256)
        source = REPO / document["source"]["path"]
        self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(), document["source"]["sha256"])
        records = document["records"]
        self.assertEqual(len(records), 60)
        self.assertEqual(sum(r["bytes"] for r in records), 37422)
        self.assertEqual(document["totals"]["relocation_qualified_windows"], 60)
        self.assertEqual(document["totals"]["data_references"], document["totals"]["data_references_equal"])
        self.assertEqual(document["totals"]["record_types"], 14)
        bodies = (PACKET / "bodies.bin").read_bytes()
        target = (REPO / document["target"]["path"]).read_bytes()
        self.assertEqual(hashlib.sha256(target).hexdigest(), TARGET_SHA256)
        intervals = sorted((r["start"], r["end"]) for r in records)
        for (_, end), (start, _) in zip(intervals, intervals[1:]):
            self.assertLessEqual(end, start)
        for record in records:
            self.assertEqual(record["component"], "staking")
            self.assertTrue(record["relocation_qualified"])
            self.assertEqual(record["non_relocation_difference_offsets"], [])
            self.assertTrue(all(check["equal"] for check in record["data_references"]))
            body = bodies[record["source_offset"]:record["source_offset"] + record["bytes"]]
            self.assertEqual(hashlib.sha256(body).hexdigest(), record["source_body_sha256"])
            masked = {i for row in record["relocations"] for i in range(row["offset"], row["offset"] + 4)}
            self.assertLess(len(masked), record["bytes"])

    def test_registered_windows_match_the_packet(self) -> None:
        document = json.loads((PACKET / "windows.json").read_text())
        registry = json.loads((REPO / "research" / "byte-windows.json").read_text())
        by_id = {w["id"]: w for w in registry["windows"]}
        registered = [by_id[r["id"]] for r in document["records"] if r["id"] in by_id]
        if not registered:
            self.skipTest("packet windows are not registered in this checkout")
        self.assertEqual(len(registered), 60)
        for record, window in zip(document["records"], registered):
            self.assertEqual((window["start"], window["end"]), (record["start"], record["end"]))
            self.assertEqual(window["component"], "staking")
            self.assertEqual(window["target_body_sha256"], record["target_body_sha256"])
            self.assertEqual(window["source"]["body_sha256"], record["source_body_sha256"])

    def test_live_rebuild_reproduces_the_packet_and_rejects_controls(self) -> None:
        proc = subprocess.run([sys.executable, str(PACKET / "verify.py"), "--self-test"], cwd=str(REPO),
                              capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
        self.assertIn("PASS: 60/60 relocation-qualified, 37422 B", proc.stdout)
        self.assertIn("189/189 data references equal", proc.stdout)
        self.assertIn("6/6 negative controls rejected", proc.stdout)



class Node115StakingFieldVisitorsExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-008-node115-staking-state-field-visitors', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _B(bytes):
            pass
        class _D(dict):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.sha256(_B(b'abcd'))
        with self.assertRaises(ValueError):
            tool.Elf(_B(bytes(64)))
        with self.assertRaisesRegex(ValueError, 'must be an exact Path'):
            tool.build('source')
        with self.assertRaisesRegex(ValueError, 'must be an exact object'):
            tool.data_checks(1, {}, object(), 0, b'')
        with self.assertRaisesRegex(ValueError, 'must be an exact dict'):
            tool.data_checks(object(), _D(), object(), 0, b'')
        with self.assertRaisesRegex(ValueError, 'must be an exact bool'):
            tool.run(1, 0)
        with self.assertRaisesRegex(ValueError, 'must be an exact object'):
            tool.controls(1, object())
        self.assertEqual(tool.sha256(b'abcd'), tool.sha256(b'abcd'))



if __name__ == "__main__":
    unittest.main()
