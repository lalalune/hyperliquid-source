import importlib.util
import json
from pathlib import Path
import unittest

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3914-evm-bn254-istanbul-thunks"


def load_verify():
    spec = importlib.util.spec_from_file_location("re011_bn254_thunks", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class EvmBn254IstanbulThunksTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_verify()
        cls.log = []
        cls.bodies, cls.rec = cls.mod.run(cls.log)

    def test_rebuild_reproduces_committed_artifacts(self):
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), self.bodies)
        self.assertEqual((PACKET / "records.json").read_bytes(), self.rec)

    def test_summary_and_controls(self):
        doc = json.loads(self.rec)
        self.assertEqual(doc["summary"], {"windows": 3, "bytes": 48, "raw_equal_bytes": 36, "masked_relocation_bytes": 12})
        self.assertEqual(doc["negative_controls"], {"tested": 9, "rejected": 9})
        self.assertEqual([r["start"] for r in doc["records"]], [0x46E8790, 0x46E7FE0, 0x46E87A0])

    def test_registered_rows_point_at_this_packet(self):
        rows = {w["id"]: w for w in self.mod.registry_windows().values() if w["id"].startswith("node115-evm-bn254-istanbul-")}
        self.assertEqual(len(rows), 3)
        for w in packet_rows(ROOT, rows.values(), "RE-011-i3914-evm-bn254-istanbul-thunks"):
            self.assertEqual(w["component"], "evm")
            self.assertEqual(w["evidence"], "research/work-items/RE-011-i3914-evm-bn254-istanbul-thunks/records.json")


if __name__ == "__main__":
    unittest.main()
