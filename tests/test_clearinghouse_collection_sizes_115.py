"""MIT. RE-007-i3916-clearinghouse-collection-sizes-115: target replay and controls.

Interprets node #115's MessagePack reader of `Clearinghouse` (0x1beb080) and
the writer 0x4481380 with tools/x86_115.py on 18 maps and sets at 1, 2, 20,
21, 64 and 65 entries, and compares with the packet's committed vectors and
records."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-i3916-clearinghouse-collection-sizes-115"


def load():
    spec = importlib.util.spec_from_file_location("clearinghouse_collection_sizes_115", PKT / "verify.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class ClearinghouseCollectionSizes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = load()
        cls.image = cls.v.p.load()
        cls.records = json.loads((PKT / "records.json").read_text())

    def test_functions(self):
        for entry, end in self.v.CALLEES.items():
            self.assertEqual(self.image.exact_fde(entry), (entry, end))
        self.assertEqual(len(self.v.CALLEES), self.records["callees"])

    def test_vectors_and_stages(self):
        lines, wrong, found = self.v.target(self.v.Sizes(self.image))
        self.assertEqual(wrong, [])
        self.assertEqual("".join(line + "\n" for line in lines), (PKT / "vectors.tsv").read_text())
        self.assertEqual({name: [[hex(v) for v in row] for row in rows] for name, rows in found.items()},
                         self.records["stages"])

    def test_controls(self):
        got = self.v.controls(self.image)
        self.assertEqual(got, self.records["mutations"])
        for row in got:
            self.assertEqual(row["result"], "the same bytes")
            self.assertTrue(row["no_longer_entered"])

    def test_stage_table(self):
        v = self.v
        self.assertEqual(len(v.STAGES), 18)
        sets = [name for name, rows in v.STAGES.items() if not rows[1] and not rows[2]]
        self.assertEqual(sorted(sets), ["halted_assets", "moh/Main/assets_at_open_interest_cap"])
        for name, rows in v.STAGES.items():
            self.assertEqual(len(rows[0]), 1, name)
            if name not in sets:
                self.assertGreaterEqual(len(rows[1]), 4, name)
                self.assertGreaterEqual(len(rows[2]), 6, name)
            # Every staged function is a function start of the target.
            for row in rows:
                for entry in row:
                    self.assertEqual(tuple(self.image.fde(entry))[0], entry)

    def test_inputs(self):
        v = self.v
        for n in v.SIZES:
            order = v.shuffled(n) if n > 1 else [1]
            self.assertEqual(sorted(order), list(range(1, n + 1)))
        seen = set()
        for name, n, raw, want in v.cases():
            self.assertNotIn(raw, seen)
            seen.add(raw)
            if n > 1:
                self.assertNotEqual(raw, want, (name, n))
        self.assertEqual(len(seen), 108)


if __name__ == "__main__":
    unittest.main()
