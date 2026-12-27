"""Controls for the REVM Context drop glue windows of the wave7 probe (node 115 0x4355f50; issue 11389)."""
import copy
import json
from pathlib import Path
import runpy
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-revm-wave7-probe-scan"


class RevmWave7ProbeTests(unittest.TestCase):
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
        self.assertEqual(self.m["verify"](self.doc, self.blob, quiet=True), (1, 287, 238))

    def test_tampering_is_rejected(self):
        self.rejects(lambda d: d["relocations"][0].pop(3))
        self.rejects(lambda d: d["windows"][0].update(component="evm"))
        self.rejects(lambda d: d["windows"][0].update(end=d["windows"][0]["end"] + 1))
        flipped = bytearray(self.blob)
        flipped[0x20] ^= 1
        self.rejects(lambda d: None, bytes(flipped))

    def test_registered_rows(self):
        shard = json.loads((ROOT / "research/byte-windows/dep-revm-wave7-probe.json").read_bytes())
        self.assertEqual([unfilled(w, DEPENDENCY_WAVES) for w in shard["windows"]], self.doc["windows"])
        self.assertEqual([(w["start"], w["component"], w.get("dependency")) for w in shard["windows"]],
                         [(0x4355F50, "foundation", "rust-core")])


if __name__ == "__main__":
    unittest.main()
