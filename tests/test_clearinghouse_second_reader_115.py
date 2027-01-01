"""MIT. RE-007-i3916-clearinghouse-second-reader-115: target replay and controls.

Compares node #115's two MessagePack readers of `Clearinghouse` (0x1beb080
and 0x4b04cf0) instruction by instruction, and interprets the second with
tools/x86_115.py on every input of four earlier packets."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-i3916-clearinghouse-second-reader-115"


def load():
    spec = importlib.util.spec_from_file_location("clearinghouse_second_reader_115", PKT / "verify.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class ClearinghouseSecondReader(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = load()
        cls.image = cls.v.p.load()
        cls.records = json.loads((PKT / "records.json").read_text())

    def test_functions(self):
        v = self.v
        self.assertEqual(self.image.exact_fde(v.SECOND[0]), v.SECOND)
        self.assertEqual(v.SECOND[1] - v.SECOND[0], v.FIRST[1] - v.FIRST[0])
        for entry, end in v.CALLEES.items():
            self.assertEqual(self.image.exact_fde(entry), (entry, end))
        self.assertEqual(len(v.CALLEES), self.records["callees"])

    def test_side_by_side(self):
        shape = self.v.static(self.image)
        self.assertEqual(json.loads(json.dumps(shape, sort_keys=True)), self.records["static"])
        first = {row[0] for row in shape["callee_pairs"]}
        second = {row[2] for row in shape["callee_pairs"]}
        self.assertEqual(len(first), len(second))
        # Bytes differ only inside 4-byte relative fields, so their number is bounded by the fields.
        differing = shape["length"] - shape["equal_bytes"]
        self.assertGreater(differing, 0)
        self.assertLessEqual(differing, 4 * (shape["calls_with_other_field"] + shape["instructions"]))

    def test_every_input(self):
        runs, ever = self.v.dynamic(self.image)
        self.assertEqual(runs, self.records["runs"])
        self.assertEqual(sum(row["inputs"] for row in runs), 697)
        self.assertTrue(all(entry in ever for entry in self.v.CALLEES))

    def test_the_second_reader_is_the_one_run(self):
        """A run enters the second reader and never the first."""
        v = self.v
        cpu = v.Second(self.image)
        cpu.begin()
        raw = next(row[2] for row in v.cd.cases())
        cpu.seen = set()
        cpu.trip(raw)
        self.assertIn(v.SECOND[0], cpu.seen)
        self.assertFalse(any(v.FIRST[0] <= pc < v.FIRST[1] for pc in cpu.seen))

    def test_controls(self):
        got = self.v.controls(self.image)
        self.assertEqual(got, self.records["mutations"])
        self.assertEqual(len(got), 4)
        self.assertEqual(sum(row["as_in_the_first_reader"] for row in got), 3)


if __name__ == "__main__":
    unittest.main()
