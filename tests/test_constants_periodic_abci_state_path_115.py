"""RE-015 (#3909): node #115 STATIC_CONFIG consumer 0x38d8100 (periodic ABCI state path) checks."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-015-node115-periodic-abci-state-path"
_SPEC = importlib.util.spec_from_file_location("re015_periodic_abci_state_path_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(verify)
WINDOW_ID = "node115-constants-periodic-abci-state-path-38d8100"


class PeriodicAbciStatePathTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rec = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        cls.linked = (PACKET / "linked.bin").read_bytes()
        cls.computed, cls.computed_linked = verify.analyze()

    def test_manifest(self) -> None:
        lines = [x for x in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if x.strip()]
        self.assertGreaterEqual(len(lines), 8)
        for line in lines:
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_records_reproduce_from_node(self) -> None:
        self.assertEqual(self.computed, self.rec)
        self.assertEqual(self.computed_linked, self.linked)

    def test_function_identity(self) -> None:
        f = self.rec["function"]
        self.assertEqual((f["start"], f["end"], f["size"]), ("0x38d8100", "0x38d823b", 315))
        self.assertTrue(f["masked_equal"])
        self.assertTrue(f["linked_equals_node"])
        self.assertEqual(f["operands"], 17)
        self.assertEqual(f["node_sha256"], hashlib.sha256(self.linked).hexdigest())
        regions = [r["region"] for r in self.rec["operands"]]
        self.assertEqual((regions.count("got"), regions.count("data"), regions.count("text"), regions.count("internal"), regions.count("plt")), (7, 5, 2, 2, 1))

    def test_caller_negative_recorded(self) -> None:
        c = self.rec["caller_negative"]
        self.assertFalse(c["matched"])
        self.assertEqual((c["start"], c["node_size"], c["ours_size"]), ("0x38d8240", 470, 501))
        self.assertLess(c["positional_masked_equal_bytes"], 470)

    def test_registry_entry(self) -> None:
        shard = json.loads((ROOT / "research/byte-windows/fp-constants.json").read_text(encoding="utf-8"))
        hits = [w for w in shard["windows"] if w["id"] == WINDOW_ID]
        self.assertEqual(len(hits), 1)
        self.assertEqual((hits[0]["start"], hits[0]["end"]), (verify.FN_VA, verify.FN_END))
        self.assertEqual(hits[0]["target_body_sha256"], hashlib.sha256(self.linked).hexdigest())
        self.assertEqual(hits[0]["source"]["path"], "research/work-items/RE-015-node115-periodic-abci-state-path/linked.bin")


if __name__ == "__main__":
    unittest.main()
