"""Offline regression tests for RE-010-i3912-action-user-sign (issue 3912, node 115)."""
from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3912-action-user-sign"
ELF = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TEXT_VA, TEXT_OFF = 0x1419300, 0x1418300


class TestActionWireI3912ActionUserSign115(unittest.TestCase):
    def test_manifest(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3912-action-user-sign/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'check.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/hooks/Cargo.toml', 'harness/hooks/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'records.json'])
        lines = [l for l in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 10)
        for line in lines:
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_bodies_equal_outside_relocations(self) -> None:
        blob = ELF.read_bytes()
        if hashlib.sha256(blob).hexdigest() != TARGET_SHA256:
            self.skipTest("pinned ELF not present (git lfs pull)")
        doc = json.loads((PACKET / "records.json").read_bytes())
        bodies = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual([(r["start"], r["end"]) for r in doc["records"]], [(0x36C5350, 0x36C5676)])
        for r in doc["records"]:
            n = r["end"] - r["start"]
            t = blob[r["start"] - TEXT_VA + TEXT_OFF:r["end"] - TEXT_VA + TEXT_OFF]
            c = bodies[r["source_offset"]:r["source_offset"] + n]
            self.assertEqual(hashlib.sha256(t).hexdigest(), r["target_body_sha256"])
            self.assertEqual(hashlib.sha256(c).hexdigest(), r["source_body_sha256"])
            mask = {x["offset"] + i for x in r["relocations"] for i in range(4)}
            self.assertEqual([i for i in range(n) if t[i] != c[i] and i not in mask], [])
            self.assertEqual(r["equal_non_relocation_bytes"], n - len(mask))

    def test_offline_log(self) -> None:
        log = (PACKET / "offline.log").read_text(encoding="utf-8")
        self.assertIn("text bytes 715/806 raw-equal; outside 23 relocation fields 714/714 equal", log)
        self.assertIn("92 arms, equal as function-relative offsets: True", log)
        self.assertIn("hook calls: 21 default arms: 71", log)
        self.assertIn("OK: 0x36c5350 equal outside relocation fields", log)


if __name__ == "__main__":
    unittest.main()
