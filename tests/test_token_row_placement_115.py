"""Held-out operand and helper controls for the token-row iterator."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-i3921-token-row-relocation-fields"
spec = importlib.util.spec_from_file_location("token_row_placement", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 required")
class Placement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.cases = v.inputs()
        cls.expected = (PACKET / "placed.bin").read_bytes()
        cls.report = json.loads((PACKET / "records.json").read_bytes())

    def test_replay(self):
        data, record = v.calculate(self.image)
        self.assertEqual(record, self.report)
        self.assertEqual(data, self.expected)
        self.assertEqual((record["raw_before"], record["raw_after"]), (500, 565))

    def test_withheld_step(self):
        at = self.image._offset(".text", v.START)
        data = bytearray(self.image.data)
        data[at:at+565] = bytes(565)
        with patch.object(self.image, "data", data):
            self.assertEqual(self.image.body(v.START, 565), bytes(565))
            linked, _ = v.predict(self.image, self.cases)
        self.assertEqual(linked, self.expected)

    def test_alternate_set_drop(self):
        # Other same-shape bodies exist. The nearest matches must agree on cleanup.
        text = v.held_out(self.image)
        candidates = self.report["helper_candidates"]
        clone, drops, replies = candidates
        with patch.object(v, "helper_candidates", side_effect=[clone, drops[::-1], replies]):
            with self.assertRaisesRegex(ValueError, "set helper edges"):
                v.helper_edges(self.image, text, self.cases[1:])

    def test_wrong_location(self):
        cases = copy.deepcopy(self.cases)
        for _, kind, _, _, obj in cases[0][1]:
            if kind == 2:
                obj["line"] = 0
        with self.assertRaisesRegex(ValueError, "location peers"):
            v.predict(self.image, cases)

    def test_missing_field(self):
        cases = copy.deepcopy(self.cases)
        cases[0][1].pop()
        with self.assertRaisesRegex(ValueError, "step fields"):
            v.predict(self.image, cases)


if __name__ == "__main__":
    unittest.main()
