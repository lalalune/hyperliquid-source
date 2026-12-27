"""Exercise the #115 report reader's symbol, relocation and unwind joins."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-i11364-unwind-sweep-foundation-reports"
probe = runpy.run_path(str(HERE / "replay.py"))


class ReportFrames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["uc"].load_target()
        cls.targets = probe["plan"]()
        cls.objects = json.loads((HERE / "objects.json").read_bytes())

    @classmethod
    def tearDownClass(cls):
        del cls.image

    def setUp(self):
        self.rows = deepcopy(self.objects["records"])

    def replay(self):
        return probe["compare"](self.image, self.targets, self.rows)

    def test_full_ledger(self):
        self.assertEqual(self.objects["target_sha256"], probe["uc"].SHA256)
        self.assertEqual(len(self.targets), 40)
        self.assertEqual(sum(int(r["bytes"]) for r in self.targets.values()), 52567)
        self.assertEqual(sum(len(r["fields"]) for r in self.rows), 1064)
        self.assertEqual(self.replay(), (HERE / "results.tsv").read_text())

    def test_aliases_have_distinct_linked_targets(self):
        pair = [r for r in self.rows if r["start"] in (0x2d4e080, 0x4e3eaa0)]
        self.assertEqual(len(pair), 2)
        a, b = pair
        self.assertEqual(a["sha256"], b["sha256"])
        self.assertEqual(a["record"], b["record"])
        def destinations(r):
            va = r["start"]
            body = self.image.body(va, r["frame"]["range"])
            return {i: va + i + 4 + int.from_bytes(body[i:i+4], "little", signed=True)
                    for i, _ in r["fields"]}
        first, second = destinations(a), destinations(b)
        self.assertEqual({i: (v, second[i]) for i, v in first.items() if v != second[i]},
                         {0xfd: (0x2df6940, 0x4e507b0), 0x174: (0x25f1b40, 0x50e6760)})

    def test_missing_or_repeated_start(self):
        self.rows[-1] = self.rows[0]
        with self.assertRaisesRegex(ValueError, "repeated record"):
            self.replay()

    def test_shifted_field_and_swapped_code(self):
        self.rows[0]["fields"][0][0] += 1
        with self.assertRaisesRegex(ValueError, "body or fields"):
            self.replay()
        self.rows[0] = deepcopy(self.objects["records"][0])
        self.rows[0]["sha256"] = self.rows[1]["sha256"]
        with self.assertRaisesRegex(ValueError, "body or fields"):
            self.replay()

    def test_shorter_inventory_entry(self):
        va = self.rows[0]["start"]
        row = dict(self.targets[va])
        row["bytes"] = int(row["bytes"]) - 1
        with self.assertRaisesRegex(ValueError, "prior extent"):
            probe["reference"](self.image, va, row)

    def test_stale_and_recomputed_digests(self):
        row = self.rows[0]
        row["frame"]["lsda"] = row["frame"]["lsda"][:-2]
        with self.assertRaisesRegex(ValueError, "frame digest"):
            self.replay()
        row["record"] = probe["ledger"].frame_digest(probe["decode"](row))
        with self.assertRaisesRegex(ValueError, "unequal frame.*lsda"):
            self.replay()

    def test_padding_is_significant(self):
        row = self.rows[0]
        row["frame"]["cfa"] += "00000000"
        row["record"] = probe["ledger"].frame_digest(probe["decode"](row))
        with self.assertRaisesRegex(ValueError, "unequal frame.*cfa"):
            self.replay()
