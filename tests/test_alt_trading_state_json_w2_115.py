"""Verify RE-010-alt-trading-state-json-trackers-and-value packet against node #115."""
import collections
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-010-alt-trading-state-json-trackers-and-value"
SHARD = ROOT / "research/byte-windows/alt-trading-state-json-w2.json"


class TestAltTradingStateJsonW2115(unittest.TestCase):
    def test_census_verify_and_corruption_controls(self):
        proc = subprocess.run(
            [sys.executable, str(PKT / "census.py"), "--verify"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("verified", proc.stdout)

    def test_zero_registry_and_shard_bound(self):
        lock = (PKT / "harness/Cargo.lock").read_text(encoding="utf-8")
        self.assertNotIn("registry+", lock)
        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        doc = json.loads((PKT / "census.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(doc["windows_total"], 100)
        index = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))
        self.assertIn(SHARD.relative_to(ROOT).as_posix(), index["shards"])
        # Every function this packet matched is registered exactly once, here or by another packet,
        # with the same target bytes; the shard holds nothing the packet did not match.
        holders = collections.defaultdict(list)
        for rel in [None, *index["shards"]]:
            rows = index["windows"] if rel is None else json.loads((ROOT / rel).read_text(encoding="utf-8"))["windows"]
            for w in rows:
                holders[w["start"], w["end"]].append(w)
        census = {(w["start"], w["end"]): w for w in doc["windows"]}
        for key, w in census.items():
            self.assertEqual([h["target_body_sha256"] for h in holders[key]], [w["target_body_sha256"]], hex(key[0]))
        self.assertTrue(shard["windows"])
        for w in shard["windows"]:
            expected = census[w["start"], w["end"]]["body_sha256"]
            cur = w
            while isinstance(cur, dict) and cur["source"]["body_sha256"] != expected and "prior_candidate" in cur:
                cur = cur["prior_candidate"]
                self.assertEqual((cur["start"], cur["end"], cur["target_body_sha256"]), (w["start"], w["end"], w["target_body_sha256"]))
            self.assertEqual(cur["source"]["body_sha256"], expected, w["id"])


if __name__ == "__main__":
    unittest.main()
