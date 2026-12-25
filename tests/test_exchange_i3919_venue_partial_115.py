"""RE-010 (issue 3919) node 115 outcome venue handlers, partial packet: recheck the recorded facts."""
import importlib.util
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3919-exchange-venue-partial"
spec = importlib.util.spec_from_file_location("venue_partial_compare", PACKET / "compare.py")
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)


class VenuePartial(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = compare.NODE.read_bytes()
        cls.log = (PACKET / "offline.log").read_text()
        cls.readme = (PACKET / "README.md").read_text()

    def test_lookup_facts(self):
        for va, size in ((0x420E150, 789), (0x420DB30, 856)):
            calls, slots, texts = compare.facts(self.node, va, size)
            self.assertEqual(calls, ["0x37c4200", "0x42320d0"])
            self.assertEqual(slots, ["0x64df9f8"])
            self.assertTrue(texts and all(t.startswith("invalid venue") for t in texts))

    def test_activate_facts(self):
        for va, stake in ((0x55DA6F0, "0x55cfa30"), (0x55DAA20, "0x55cf5d0")):
            calls, slots, texts = compare.facts(self.node, va, 815)
            self.assertIn(stake, calls)
            self.assertIn("0x64e7d18", slots)
            joined = " ".join(texts)
            for text in ("already activated", "deployment disabled", "invalid outcome deployer",
                         "duplicate venue name", "invalid deployer"):
                self.assertIn(text, joined)

    def test_readme_numbers_come_from_log(self):
        rows = re.findall(r"^(0x[0-9a-f]+) target (\d+) B (\d+) ins \| probe (\w+) (\d+) B (\d+) ins \| "
                          r"equal normalized ins (\d+)", self.log, re.M)
        self.assertEqual(len(rows), 4)
        for va, size, tins, name, psize, _pins, same in rows:
            self.assertNotEqual(size, psize, "a same-length probe would need a candidate window")
            self.assertIn(f"| {psize} | {same} of {tins} |", self.readme)
        self.assertIn("no window is registered", self.readme)


if __name__ == "__main__":
    unittest.main()
