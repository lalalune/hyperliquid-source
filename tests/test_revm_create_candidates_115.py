"""Controls for node #115 revm CREATE / CREATE2 unmatched same-extent candidates (RE-002-node115-revm-create-candidates)."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-revm-create-candidates"
spec = importlib.util.spec_from_file_location("revm_create_candidates", PACKET / "verify.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class RevmCreateCandidatesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.TARGET.read_bytes())
        cls.recorded = json.loads((PACKET / "records.json").read_text())
        cls.compiled = packet.load(cls.recorded)

    def test_recorded_comparison(self):
        self.assertEqual(packet.build_records(self.image, self.compiled), self.recorded)
        got = [(r["start"], r["comparison"]["bytes"], r["comparison"]["raw_equal_bytes"],
                len(r["comparison"]["non_relocation_difference_offsets"]), r["comparison"]["relocation_qualified"])
               for r in self.recorded["records"]]
        self.assertEqual(got, [(0x4F07460, 1658, 1542, 29, False), (0x4F07AE0, 1442, 1332, 24, False)])

    def test_controls(self):
        packet.controls(self.image, self.compiled)

    def test_registry_rows(self):
        shard = json.loads(packet.SHARD.read_text())
        self.assertEqual(shard["windows"], packet.windows(self.recorded))
        for w in shard["windows"]:
            self.assertIn("unmatched same-extent candidate", w["label"])
            self.assertEqual((w["component"], w["dependency"]), ("evm", "vendored-crates"))
        index = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn(packet.SHARD.relative_to(ROOT).as_posix(), index["shards"])


if __name__ == "__main__":
    unittest.main()
