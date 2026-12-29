"""Offline checks for RE-005-node115-serialization-unwind-wave1 (#3907, #3929)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-serialization-unwind-wave1"
NODE = ROOT / "artifacts/node/115/hl-node"


def _verify():
    spec = importlib.util.spec_from_file_location("re005_ser_unwind_w1_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SerializationUnwindWave1115(unittest.TestCase):
    def test_manifest_hashes(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-node115-serialization-unwind-wave1/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, digest, rel)

    @unittest.skipUnless(NODE.exists(), "node #115 binary required")
    def test_committed_unwind_and_lsda_records_match_target_and_reject_controls(self):
        v = _verify()
        rec = json.loads((PACKET / "records.json").read_text())
        tgt = v.Target(NODE.read_bytes())
        stats = v.verify_records(rec, tgt)
        self.assertEqual(stats["total"], 48)
        self.assertEqual((stats["zr"], stats["zplr"]), (35, 13))
        self.assertEqual(stats["cfa_exact"], 48)
        self.assertEqual(stats["lsda_exact"], 13)
        self.assertEqual(v.run_controls(rec, tgt), 6)


if __name__ == "__main__":
    unittest.main()
