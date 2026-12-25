"""Controls for node #115 revm CREATE / CREATE2 unmatched same-extent candidates (RE-002-node115-revm-create-candidates)."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry
from replaced_rows import ReplacedRows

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
        # RE-002-i11389-revm-create owns both windows with equal bodies and keeps these rows as prior candidates.
        registry = load_registry(ROOT)
        live = {w["start"]: w for w in registry["windows"] if w["target"] == "node115"}
        rows, expected = ReplacedRows(ROOT, registry), packet.windows(self.recorded)
        kept = [rows.pinned(live[w["start"]], w.__eq__) for w in expected]
        self.assertEqual(kept, expected)
        for w in kept:
            self.assertIn("unmatched same-extent candidate", w["label"])
            self.assertEqual((w["component"], w["dependency"]), ("evm", "vendored-crates"))
        index = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn(packet.SHARD.relative_to(ROOT).as_posix(), index["shards"])


if __name__ == "__main__":
    unittest.main()
