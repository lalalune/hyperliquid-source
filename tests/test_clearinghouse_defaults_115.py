"""MIT. RE-007-i3916-clearinghouse-defaults-115: target replay and controls.

Interprets node #115's MessagePack reader of `Clearinghouse` (0x1beb080) and
the writer 0x4481380 on what it returns with tools/x86_115.py, and compares
with the packet's committed vectors and records."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-i3916-clearinghouse-defaults-115"


def load():
    spec = importlib.util.spec_from_file_location("clearinghouse_defaults_115", PKT / "verify.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class ClearinghouseDefaults(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = load()
        cls.image = cls.v.p.load()
        cls.records = json.loads((PKT / "records.json").read_text())

    def test_functions(self):
        for entry, end in self.v.CALLEES.items():
            self.assertEqual(self.image.exact_fde(entry), (entry, end))
        self.assertEqual(len(self.v.CALLEES), self.records["callees"])

    def test_vectors(self):
        lines, wrong = self.v.target(self.v.House(self.image))
        self.assertEqual(wrong, [])
        self.assertEqual("".join(line + "\n" for line in lines), (PKT / "vectors.tsv").read_text())
        self.assertEqual(len(lines), self.records["inputs"])

    def test_controls(self):
        got = self.v.controls(self.image)
        self.assertEqual(got, self.records["mutations"])
        self.assertTrue(all(row["changed"] for row in got))

    def test_model_shape(self):
        v = self.v
        full, small = v.tree(v.HOUSE), v.tree(v.HOUSE, False)
        self.assertEqual(len(full), 19)
        self.assertEqual(len(small), 16)
        self.assertLess(len(v.pack(small)), len(v.pack(full)))
        # The form without names keeps the variant name and nothing else.
        plain = v.pack(full, False)
        self.assertIn(b"\xa4Main", plain)
        self.assertNotIn(b"meta", plain)
        kinds = [needed for _, needed, _ in v.fields(v.HOUSE)]
        self.assertEqual((kinds.count(1), kinds.count(0), kinds.count(2)), (43, 19, 1))

    def test_inputs_differ_from_the_full_one(self):
        v = self.v
        full = v.pack(v.tree(v.HOUSE))
        for group, label, raw, want in v.cases():
            # A nil for a field whose value is nil in the model is the full input itself.
            if group in ("without", "twice", "other") or (group == "nil" and want is None):
                self.assertNotEqual(raw, full, (group, label))
            if group == "other":
                self.assertNotEqual(want, full, label)


if __name__ == "__main__":
    unittest.main()
