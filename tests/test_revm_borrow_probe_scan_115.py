"""Controls for the REVM 41.0.0 borrowed-database probe windows (node 115 0x2972200, 0x4f00a90, 0x4f00f10; issue 11389)."""
import copy
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-revm-borrow-probe-scan"


class RevmBorrowProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / "census.py"))
        cls.doc = json.loads((PACKET / "windows.json").read_bytes())
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def rejects(self, edit, blob=None):
        doc = copy.deepcopy(self.doc)
        edit(doc)
        with self.assertRaises(ValueError):
            self.m["verify"](doc, self.blob if blob is None else blob, quiet=True)

    def test_comparison(self):
        self.assertEqual(self.m["verify"](self.doc, self.blob, quiet=True), (3, 1804, 1631))

    def test_tampering_is_rejected(self):
        self.rejects(lambda d: d["relocations"][0].pop(3))
        self.rejects(lambda d: d["windows"][1].update(component="foundation"))
        self.rejects(lambda d: d["windows"][2].update(end=d["windows"][2]["end"] + 1))
        flipped = bytearray(self.blob)
        flipped[0x20] ^= 1
        self.rejects(lambda d: None, bytes(flipped))

    def test_registered_rows(self):
        shard = json.loads((ROOT / "research/byte-windows/dep-revm-borrow-probe.json").read_bytes())
        self.assertEqual(shard["windows"], self.doc["windows"])
        self.assertEqual([(w["start"], w["component"], w.get("dependency")) for w in shard["windows"]],
                         [(0x2972200, "evm", "vendored-crates"), (0x4F00A90, "assets", "vendored-crates"),
                          (0x4F00F10, "assets", "vendored-crates")])


if __name__ == "__main__":
    unittest.main()
