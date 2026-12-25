"""Controls for the REVM 41.0.0 borrowed-database probe windows (node 115 0x4f00a90, 0x4f00f10; issue 11389)."""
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
        self.assertEqual(self.m["verify"](self.doc, self.blob, quiet=True), (2, 1406, 1261))

    def test_tampering_is_rejected(self):
        self.rejects(lambda d: d["relocations"][0].pop(3))
        self.rejects(lambda d: d["windows"][1].update(component="foundation"))
        self.rejects(lambda d: d["windows"][1].update(end=d["windows"][1]["end"] + 1))
        flipped = bytearray(self.blob)
        flipped[0x20] ^= 1
        self.rejects(lambda d: None, bytes(flipped))

    def test_registered_rows(self):
        shard = json.loads((ROOT / "research/byte-windows/dep-revm-borrow-probe.json").read_bytes())
        self.assertEqual(len(shard["windows"]), len(self.doc["windows"]))
        for i, (lw, ew) in enumerate(zip(shard["windows"], self.doc["windows"])):
            self.assertEqual((lw["start"], lw["end"], lw["target_body_sha256"]), (ew["start"], ew["end"], ew["target_body_sha256"]))
            cur = lw
            while cur.get("evidence") != ew["evidence"] and "prior_candidate" in cur:
                cur = cur["prior_candidate"]
            self.assertEqual(cur, ew)
            self.assertEqual(cur["relocations"], {
                "path": cur["evidence"], "pointer": ["relocations", i],
            })
            self.assertEqual(len(self.doc["relocations"][i]), (9, 29)[i])
        self.assertEqual([(w["start"], w["component"], w.get("dependency")) for w in shard["windows"]],
                         [(0x4F00A90, "assets", "vendored-crates"), (0x4F00F10, "assets", "vendored-crates")])


if __name__ == "__main__":
    unittest.main()
