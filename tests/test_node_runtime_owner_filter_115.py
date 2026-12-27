"""Static controls for #3927, node #115."""
from pathlib import Path
import copy
import importlib.util
import json
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-owner-filter-placement"
spec = importlib.util.spec_from_file_location("owner_filter_placement", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 required")
class OwnerFilter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.raw, cls.fields, cls.search = v.inputs()
        cls.destinations, cls.aliases = v.resolve(cls.image, cls.fields, cls.search)
        cls.expected = (PACKET / "linked.bin").read_bytes()

    def test_replay(self):
        linked, report = v.calculate(self.image)
        self.assertEqual(linked, self.expected)
        self.assertEqual(report, json.loads((PACKET / "records.json").read_bytes()))
        self.assertEqual((report["raw_before"], report["raw_after"]), (751, 767))

    def test_no_filter_bytes(self):
        original = self.image.body
        def other_body(addr, size):
            self.assertTrue(addr >= v.END or addr + size <= v.START)
            return original(addr, size)
        with patch.object(self.image, "body", other_body):
            resolved, _ = v.resolve(self.image, self.fields, self.search)
            self.assertEqual(v.place(v.START, self.raw, self.fields, resolved), self.expected)

    def test_other_matching_search(self):
        self.assertEqual(len(self.aliases), 8)
        for alias in self.aliases:
            targets = self.destinations.copy()
            targets[1] = alias
            linked = v.place(v.START, self.raw, self.fields, targets)
            self.assertEqual(linked == self.expected, alias == v.search_binding())

    def test_redirect_each_operand(self):
        for i, field in enumerate(self.fields):
            targets = self.destinations.copy()
            targets[i] += 8
            linked = v.place(v.START, self.raw, self.fields, targets)
            diff = {j for j, (a, b) in enumerate(zip(linked, self.expected)) if a != b}
            self.assertTrue(diff and diff <= set(range(field["offset"], field["offset"] + 4)))

    def test_missing_or_wrong_kind(self):
        for fields in [self.fields[:-1], copy.deepcopy(self.fields)]:
            if len(fields) == 5:
                fields[3]["kind"] = 4
            with self.assertRaisesRegex(ValueError, "filter roles"):
                v.resolve(self.image, fields, self.search)

    def test_nonzero_placeholder(self):
        bad = bytearray(self.raw)
        bad[100] = 1
        with self.assertRaisesRegex(ValueError, "placeholder"):
            v.place(v.START, bad, self.fields, self.destinations)


if __name__ == "__main__":
    unittest.main()
