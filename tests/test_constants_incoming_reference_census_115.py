"""RE-015 (issue 3909): incoming references to global_constants-private data, node 115 census."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-015-node115-constants-incoming-reference-census"
_SPEC = importlib.util.spec_from_file_location("re015_incoming_reference_census", PACKET / "census.py")
census = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(census)


class IncomingReferenceCensusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.saved = json.loads((PACKET / "census.json").read_text(encoding="utf-8"))

    def test_manifest(self) -> None:
        lines = [x for x in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if x.strip()]
        self.assertEqual({ln.split(None, 1)[1].strip().lstrip('*') for ln in lines if ln.strip()}, {'README.md', 'census.py', 'census.json', 'offline.log'})
        for line in lines:
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_scan_reproduces_from_node(self) -> None:
        self.assertEqual(census.scan(), self.saved["scan"])

    def test_summary_counts(self) -> None:
        scan, summ = self.saved["scan"], self.saved["summary"]
        self.assertEqual((scan["text_fdes"], summ["referencing_fdes"], summ["referencing_bytes"]), (135313, 155, 437973))
        self.assertEqual((summ["force_only_fdes"], summ["force_only_bytes"], summ["other_fdes"]), (141, 416768, 14))
        self.assertEqual(sum(summ["registry_snapshot_force_only"].values()), 141)
        f64 = [r["start"] for r in scan["fdes"] if "f64_table" in r["refs"]]
        self.assertEqual(f64, ["0x15474d0"])
        for r in scan["fdes"]:
            self.assertFalse(census.CGU[0] <= int(r["start"], 16) < census.CGU[1])


if __name__ == "__main__":
    unittest.main()
