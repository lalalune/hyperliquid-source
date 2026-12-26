"""Offline checks for RE-005-node115-serialization-unwind-wave3 (#3907, #3929)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-serialization-unwind-wave3"
NODE = ROOT / "artifacts/node/115/hl-node"


def _verify():
    spec = importlib.util.spec_from_file_location("re005_ser_unwind_w3_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SerializationUnwindWave3115(unittest.TestCase):
    def test_manifest_hashes(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'offline.log', 'records.json', 'verify.py'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, digest, rel)

    def test_disjoint_from_prior_serialization_unwind_packets(self):
        cur = {int(r["start"], 16) for r in json.loads((PACKET / "records.json").read_text())["rows"]}
        prior = set()
        for rel in (
            "research/work-items/RE-005-node115-bincode-fork-unwind-records/records.json",
            "research/work-items/RE-005-node115-bincode-fork-container-unwind-records/records.json",
            "research/work-items/RE-005-node115-serialization-unwind-wave1/records.json",
            "research/work-items/RE-005-node115-serialization-unwind-wave2/records.json",
        ):
            doc = json.loads((ROOT / rel).read_text())
            for k in ("windows", "records", "rows"):
                if isinstance(doc.get(k), list):
                    for r in doc[k]:
                        v = r.get("start")
                        prior.add(int(v, 16) if isinstance(v, str) else v)
        self.assertEqual(len(prior), 189)
        self.assertEqual(len(cur), 13)
        self.assertTrue(cur.isdisjoint(prior))

    @unittest.skipUnless(NODE.exists(), "node #115 binary required")
    def test_committed_unwind_and_lsda_records_match_target_and_reject_controls(self):
        v = _verify()
        rec = json.loads((PACKET / "records.json").read_text())
        tgt = v.Target(NODE.read_bytes())
        stats = v.verify_records(rec, tgt)
        self.assertEqual(stats["total"], 13)
        self.assertEqual(stats["cfa_exact"], 13)
        self.assertEqual(stats["lsda_exact"], stats["zplr"])
        self.assertEqual(v.run_controls(rec, tgt), 6)


if __name__ == "__main__":
    unittest.main()
