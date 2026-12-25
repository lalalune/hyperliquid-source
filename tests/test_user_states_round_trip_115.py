"""MIT. RE-007-i3916-user-states-round-trip-115: target replay and controls.

Interprets node #115's MessagePack reader of `UserStates` (0x1929ae0) and the
window of the Clearinghouse writer that writes the value back, with
tools/x86_115.py, and compares with the packet's committed vectors and records.
The Rust comparison of the packet is not run here."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-i3916-user-states-round-trip-115"


def load():
    spec = importlib.util.spec_from_file_location("user_states_round_trip_115", PKT / "verify.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class UserStatesRoundTrip(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = load()
        cls.image = cls.v.p.load()
        cls.records = json.loads((PKT / "records.json").read_text())

    def test_functions(self):
        self.assertEqual(self.image.exact_fde(self.v.READER[0]), self.v.READER)
        for entry, end in self.v.CALLEES.items():
            self.assertEqual(self.image.exact_fde(entry), (entry, end))
        self.assertEqual(len(self.v.CALLEES), self.records["callees"])

    def test_thread_local_sites(self):
        # The three modelled sites hold the bytes the model stands for.
        for site, (raw, _, after) in self.v.TLS.items():
            self.assertEqual(self.v.blob(self.image, site, after - site).hex(), raw)

    def test_vectors(self):
        lines, tally = self.v.target(self.v.Reader(self.image))
        self.assertEqual("".join(line + "\n" for line in lines), (PKT / "vectors.tsv").read_text())
        self.assertEqual(tally, self.records["outcomes"])

    def test_controls(self):
        # Also checks that other hasher keys and another fill of the record give the same bytes.
        got = self.v.controls(self.image)
        self.assertEqual(got, self.records["mutations"])
        self.assertTrue(all(row["outcome"] != "same" for row in got))

    def test_model_is_not_vacuous(self):
        # The kept order differs from the given one, and a repeated asset has no kept form.
        states = dict(self.v.extra())
        given = states["oi,unsorted"]
        self.assertNotEqual(self.v.wire(given, True), self.v.wire(self.v.normal(given), True))
        self.assertIsNone(self.v.normal(states["oi,repeat"]))


if __name__ == "__main__":
    unittest.main()
