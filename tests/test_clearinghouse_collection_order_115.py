"""MIT. RE-007-i3916-clearinghouse-collection-order-115: target replay and controls.

Interprets node #115's MessagePack reader of `Clearinghouse` (0x1beb080) and
the writer 0x4481380 with tools/x86_115.py on inputs with several entries in
twenty lists and maps, and compares with the packet's committed vectors and
records."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-i3916-clearinghouse-collection-order-115"


def load():
    spec = importlib.util.spec_from_file_location("clearinghouse_collection_order_115", PKT / "verify.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class ClearinghouseCollectionOrder(unittest.TestCase):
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
        lines, wrong = self.v.target(self.v.Order(self.image))
        self.assertEqual(wrong, [])
        self.assertEqual("".join(line + "\n" for line in lines), (PKT / "vectors.tsv").read_text())
        self.assertEqual(len(lines), self.records["inputs"])

    def test_controls(self):
        got = self.v.controls(self.image)
        self.assertEqual(got, self.records["mutations"])
        for row in got:
            self.assertEqual(row["then"], "read")
            self.assertIn(row["found_with"], row["changed"])

    def test_inputs_are_out_of_order(self):
        v = self.v
        for path, kind, keys in v.COLLECTIONS:
            ordered = sorted(keys, key=v.rank)
            self.assertEqual(len(set(map(v.rank, keys))), len(keys), path)
            self.assertNotEqual(list(keys), ordered, path)
            self.assertNotEqual(list(reversed(keys)), ordered, path)
        self.assertEqual(sorted(k for _, k, _ in v.COLLECTIONS).count(v.MAP), 16)

    def test_expectations_differ_from_inputs(self):
        # For a map or set the expected bytes are not the input's: the order changes.
        kinds = {"/".join(path): kind for path, kind, _ in self.v.COLLECTIONS}
        for group, label, raw, want in self.v.cases():
            if group == "order" and kinds[label.split(":")[0]] != self.v.LIST:
                self.assertNotEqual(raw, want, label)


if __name__ == "__main__":
    unittest.main()
