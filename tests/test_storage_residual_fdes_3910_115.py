"""Checks for RE-009-i3910-storage-residual-fdes (node #115, Refs #3910)."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3910-storage-residual-fdes"
sys.path.insert(0, str(ROOT / "tools"))
import verify_packets  # noqa: E402


def load():
    spec = importlib.util.spec_from_file_location("i3910_residual", PACKET / "residual.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class StorageResidual115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load()
        cls.doc = json.loads((PACKET / "residual.json").read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-storage-residual-fdes/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'residual.json', 'residual.py'])
        entries = verify_packets.parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertEqual(len(entries), 4)
        for digest, rel in entries:
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_check_and_totals(self):
        self.mod.check()
        d = self.doc
        self.assertEqual((d["storage_disjoint_fdes"], d["storage_disjoint_bytes"]), (113, 59788))
        self.assertEqual((d["residual_fdes"], d["residual_bytes"]), (31, 28099))
        self.assertEqual(d["storage_registered_bytes"] + d["residual_bytes"], d["storage_disjoint_bytes"])
        starts = [r["start"] for r in d["records"]]
        self.assertEqual(starts, sorted(starts))
        log = (PACKET / "offline.log").read_text()
        self.assertIn("residual 31 (28,099 B)", log)
        self.assertIn("a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", log)

    def test_observations(self):
        by = dict((r["start"], r) for r in self.doc["records"])
        for thunk, dest in ((0x46DCF90, 0x5CA7EA0), (0x56161A0, 0x5CA7EA0), (0x1695CD0, 0x14566A0), (0x1698D10, 0x167FA70)):
            self.assertEqual([g["destination"] for g in by[thunk]["got_calls"]], [dest])
            self.assertTrue(by[thunk]["got_calls"][0]["registered"])
        for fmt, loop, owner in ((0x457DCF0, 0x41C6D50, 0x4468E30), (0x5431B10, 0x50EDE10, 0x59FFA30), (0x23377F0, 0x25F8440, 0x25D3F20)):
            self.assertEqual(by[fmt]["bytes"], 181)
            self.assertEqual(by[loop]["bytes"], 585)
            self.assertEqual([x["fde"] for x in by[loop]["referrers"]], [fmt])
            self.assertEqual([x["fde"] for x in by[fmt]["referrers"]], [owner])
            self.assertTrue(any("db/src/db_home.rs" in loc for loc in by[owner]["locations"]))
        self.assertEqual([x["fde"] for x in by[0x5165970]["referrers"]], [0x4E33EF0])

    def test_covering_negative_control(self):
        intervals = [(10, 20, "a"), (30, 40, "b")]
        self.assertEqual(self.mod.covering(intervals, 12, 14), ["a"])
        self.assertEqual(self.mod.covering(intervals, 20, 30), [])
        self.assertEqual(self.mod.covering(intervals, 19, 31), ["b", "a"])


if __name__ == "__main__":
    unittest.main()
