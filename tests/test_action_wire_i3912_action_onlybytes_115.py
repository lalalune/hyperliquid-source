"""Offline regression tests for RE-010-i3912-action-onlybytes (issue 3912, node 115)."""
from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3912-action-onlybytes"
ELF = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TEXT_VA, TEXT_OFF = 0x1419300, 0x1418300


class TestActionWireI3912ActionOnlyBytes115(unittest.TestCase):
    def test_manifest(self) -> None:
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'bodies.bin', 'check.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'harness/src/separate.rs', 'offline.log', 'records.json'])
        lines = [l for l in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 9)
        for line in lines:
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_bodies_equal_outside_relocations(self) -> None:
        blob = ELF.read_bytes()
        if hashlib.sha256(blob).hexdigest() != TARGET_SHA256:
            self.skipTest("pinned ELF not present (git lfs pull)")
        doc = json.loads((PACKET / "records.json").read_bytes())
        bodies = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual([(r["start"], r["end"]) for r in doc["records"]], [(0x36B1570, 0x36B15FF), (0x3B5A620, 0x3B5A623)])
        for r in doc["records"]:
            n = r["end"] - r["start"]
            t = blob[r["start"] - TEXT_VA + TEXT_OFF:r["end"] - TEXT_VA + TEXT_OFF]
            c = bodies[r["source_offset"]:r["source_offset"] + n]
            self.assertEqual(hashlib.sha256(t).hexdigest(), r["target_body_sha256"])
            self.assertEqual(hashlib.sha256(c).hexdigest(), r["source_body_sha256"])
            mask = {x["offset"] + i for x in r["relocations"] for i in range(4)}
            self.assertEqual([i for i in range(n) if t[i] != c[i] and i not in mask], [])
            self.assertEqual(r["equal_non_relocation_bytes"], n - len(mask))
        self.assertEqual(blob[0x3B5A620 - TEXT_VA + TEXT_OFF:0x3B5A623 - TEXT_VA + TEXT_OFF], bytes.fromhex("b001c3"))

    def test_offline_log(self) -> None:
        log = (PACKET / "offline.log").read_text(encoding="utf-8")
        self.assertIn("text bytes 124/143 raw-equal; outside 5 relocation fields 123/123 equal", log)
        self.assertIn("OK: both functions equal outside relocation fields", log)


if __name__ == "__main__":
    unittest.main()
