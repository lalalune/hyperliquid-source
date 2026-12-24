"""MIT. RE-007-i3916-user-row-round-trip-115: target replay and controls.

Interprets node #115's MessagePack reader of `UserStates` (0x1929ae0) on user
rows with positions, daily volumes and the time `l`, and the list writer
0x416a630 on what the reader built, with tools/x86_115.py. Compares with the
packet's committed vectors and records."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-i3916-user-row-round-trip-115"


def load():
    spec = importlib.util.spec_from_file_location("user_row_round_trip_115", PKT / "verify.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class UserRowRoundTrip(unittest.TestCase):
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
        lines, tally = self.v.target(self.v.Rows(self.image))
        self.assertEqual("".join(line + "\n" for line in lines), (PKT / "vectors.tsv").read_text())
        self.assertEqual(tally, self.records["outcomes"])

    def test_controls(self):
        # Also checks that other hasher keys and another fill of the record give the same bytes.
        got = self.v.controls(self.image)
        self.assertEqual(got, self.records["mutations"])
        self.assertTrue(all(row["outcome"] != "same" for row in got))

    def test_model_is_not_vacuous(self):
        # The kept order differs from the given one; a repeated asset and a zero leverage have none.
        inputs = {label: rows for group, label, rows, _ in self.v.cases() if group in ("more", "positions")}
        given = self.v.decode(inputs["positions,unsorted"])[0]
        self.assertNotEqual(self.v.encode(self.v.kept(given)), inputs["positions,unsorted"])
        self.assertEqual(self.v.kept(self.v.decode(inputs["positions,repeat"])[0]), "duplicate key")
        self.assertIn("nonzero", self.v.kept(self.v.decode(inputs["l=C0"])[0]))

    def test_codec_round_trip(self):
        # The packet's decoder and encoder are inverse on every input, so the model adds only the order.
        for _, label, rows, _ in self.v.cases():
            tree, end = self.v.decode(rows)
            self.assertEqual((end, self.v.encode(tree)), (len(rows), rows), label)


if __name__ == "__main__":
    unittest.main()
