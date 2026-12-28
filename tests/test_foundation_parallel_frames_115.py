"""Code and cleanup regions of the nine adjacent #115 parallel map collectors."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/"research/work-items/RE-002-i11364-unwind-sweep-foundation-parallel"
probe = runpy.run_path(str(PACKET/"replay.py"))


class ParallelFrames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["uc"].load_target()
        cls.saved = json.loads((PACKET/"records.json").read_bytes())

    def setUp(self):
        self.doc = deepcopy(self.saved)

    def compare(self):
        return probe["compare"](self.doc, self.image)

    def test_join_and_credit(self):
        traces, ledger = self.compare()
        self.assertEqual(ledger, (PACKET/"results.tsv").read_text())
        self.assertEqual(traces, json.loads((PACKET/"calls.json").read_bytes()))
        self.assertEqual([int(x.split()[0], 16) for x in ledger.splitlines()[1:]],
                         [0x3C6D480, 0x3C6D620, 0x3C6D7B0, 0x3C6D940, 0x3C6DAC0, 0x3C6DC40, 0x3C6DDD0, 0x3C6E0E0])
        self.assertEqual(sum(probe["NEW"].values()), 3115)
        self.assertEqual(sum(map(len, traces.values())), 97)

    def test_specific_calls(self):
        traces, _ = self.compare()
        for key, calls in traces.items():
            with self.subTest(case=key):
                self.assertIsNone(calls[4][1])
                self.assertEqual(calls[2][1:], [0, 0])
                self.assertGreater(calls[3][1], 0)
                self.assertGreater(calls[5][1], 0)
        for key, indices in (("tree", [6, 8, 10]), ("funding", [10]), ("pair", [6, 10]),
                             ("deficit", [10]), ("split", [6, 8, 10])):
            calls = traces[key]
            self.assertEqual([i for i, (_, _, action) in enumerate(calls) if action], indices)
            self.assertEqual(calls[10][1], calls[12][0])
        self.assertEqual(traces["pair"][6], [0x13E, 0x145, 1])
        self.assertEqual(traces["funding"][6], [0x13E, 0, 0])

    def test_call_boundary_and_action(self):
        code = bytes.fromhex("e800000000")
        for site, filters in [((1, 4, 0, 0), {}), ((0, 4, 0, 0), {}), ((0, 5, 2, 1), {1: (1,)})]:
            with self.subTest(site=site), self.assertRaises(ValueError):
                probe["classify"](code, {"sites": [site], "filters": filters})

    def test_cfa_padding_and_lsda(self):
        for field in ("cfa", "lsda"):
            with self.subTest(field=field):
                self.doc = deepcopy(self.saved)
                row = self.doc["rows"][4]
                row["frame"][field] += "00000000"
                shared = probe["shared"]
                row["record"] = shared["ledger"].frame_digest(shared["decode"](row["frame"]))
                with self.assertRaisesRegex(ValueError, "frame differs"):
                    self.compare()

    def test_relocation_binding(self):
        for key, idx, value in (("addends", 5, 0), ("relocations", 5, [301, 4]), ("names", 7, "_Unwind_Resume")):
            with self.subTest(field=key):
                self.doc = deepcopy(self.saved)
                self.doc["rows"][4][key][idx] = value
                with self.assertRaises(ValueError):
                    self.compare()

    def test_full_extent_and_target(self):
        row = self.doc["rows"][0]
        row["body"] = row["body"][:-2]
        with self.assertRaisesRegex(ValueError, "extent"):
            self.compare()
        self.doc["target_sha256"] = "f"*64
        with self.assertRaisesRegex(ValueError, "target"):
            self.compare()

    def test_controls(self):
        for key, index in (("plain", 4), ("flat", 8), ("bools", 0)):
            with self.subTest(key=key):
                self.doc = deepcopy(self.saved)
                self.doc[key] = dict(self.doc["rows"][index], case=key)
                with self.assertRaises(ValueError):
                    self.compare()


if __name__ == "__main__":
    unittest.main()
