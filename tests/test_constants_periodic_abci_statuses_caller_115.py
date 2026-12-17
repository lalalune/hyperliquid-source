"""RE-015 (issue 3909): node 115 periodic ABCI state path pair 0x38d8240 (caller of 0x38d8100), relocation-qualified rebuild."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-015-node115-periodic-abci-statuses-caller"
_SPEC = importlib.util.spec_from_file_location("re015_periodic_abci_caller_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(verify)
WINDOW_ID = "node115-abci-periodic-abci-state-paths-38d8240"


class PeriodicAbciStatusesCallerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rec = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        cls.ours = (PACKET / "ours.bin").read_bytes()
        cls.computed = verify.analyze()

    def test_manifest(self) -> None:
        lines = [x for x in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if x.strip()]
        self.assertGreaterEqual(len(lines), 12)
        for line in lines:
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_records_reproduce_from_node(self) -> None:
        self.assertEqual(self.computed, self.rec)

    def test_function(self) -> None:
        f = self.rec["function"]
        self.assertEqual((f["start"], f["end"], f["size"]), ("0x38d8240", "0x38d8416", 470))
        self.assertTrue(f["relocation_qualified"])
        self.assertEqual((f["relocation_fields"], f["raw_equal_bytes"], f["internal_branches"]), (23, 379, 3))
        self.assertEqual(f["ours_sha256"], hashlib.sha256(self.ours).hexdigest())
        self.assertEqual(self.rec["masked_equal_twins"], [])

    def test_operands_identified(self) -> None:
        checks = [r["check"] for r in self.rec["operands"]]
        self.assertEqual(len(checks), 23)
        self.assertEqual(sum(c == "STATIC_CONFIG LazyLock cell" for c in checks), 1)
        self.assertTrue(any("node115-abci-periodic-abci-state-path-38d8100" in c for c in checks))
        self.assertTrue(any(c.startswith("rodata 10 B equal to the harness: c0062f646174612fc000") for c in checks))
        self.assertTrue(any(c == "promoted &str static equal to the harness: periodic_abci_state_statuses" for c in checks))
        self.assertEqual(sum("force-instances" in c for c in checks), 2)
        locs = [(p["file"].rsplit("/library/", 1)[1], p["line"], p["col"]) for p in self.rec["panic_locations"][1:]]
        self.assertTrue(self.rec["panic_locations"][0]["file"].endswith("chrono/src/datetime/mod.rs"))
        self.assertEqual(locs, [("std/src/sync/once.rs", 219, 20)])

    def test_registry_entry(self) -> None:
        shard = json.loads((ROOT / "research/byte-windows/fp-abci.json").read_text(encoding="utf-8"))
        hits = [w for w in shard["windows"] if w["id"] == WINDOW_ID]
        self.assertEqual(len(hits), 1)
        w = hits[0]
        self.assertEqual((w["start"], w["end"], w["component"]), (verify.FN_VA, verify.FN_END, "abci"))
        self.assertEqual(w["target_body_sha256"], self.rec["function"]["node_sha256"])
        self.assertEqual(w["source"]["body_sha256"], hashlib.sha256(self.ours).hexdigest())
        self.assertEqual(w["relocations"], dict(path="research/work-items/RE-015-node115-periodic-abci-statuses-caller/records.json", pointer=["relocations"]))


if __name__ == "__main__":
    unittest.main()
