"""#3906. Preserve the tmp_path counterexample and check conditional cleanup."""
import copy
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/"research/work-items/RE-001-node115-foundation-tmp-path"
api = runpy.run_path(str(PACKET/"verify.py"))


def flip(data, pos):
    return data[:pos] + bytes([data[pos] ^ 1]) + data[pos+1:]


class TmpPathTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.im = api["load_image"]()
        cls.facts = json.loads((PACKET/"objects.json").read_bytes())
        cls.obj = (api["OLD"]/"rebuilt.bin").read_bytes()[:915]
        cls.target = api["read"](cls.im, api["START"], 915)

    def test_comparison_and_cleanup(self):
        report = api["verify"](self.im, self.facts)
        self.assertEqual((report["cases"], report["steps_per_body"]), (57, 7932))
        self.assertEqual((report["helper_instructions"], report["writer_instructions"]), (215, 48))
        self.assertFalse(report["qualified"])
        self.assertEqual((report["raw_equal"], report["fixed_equal"]), (790, 789))
        self.assertEqual(len(report["regions"]), 8)

    def test_operand_changes_and_extra_masks(self):
        rels = self.facts["relocations"]
        labels = self.facts["symbols"]
        for pos, _, _, _ in api["EDGES"]:
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                api["check_body"](self.obj, flip(self.target, pos), rels, labels)
        for pos in api["DIFF"]:
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                api["check_body"](self.obj, self.target, [*rels, dict(offset=pos, kind=2, addend=-4)],
                                  [*labels, "register"])
        with self.assertRaises(ValueError):
            api["check_body"](bytes.fromhex(self.facts["controls"]["code_dir"]["source"]),
                              self.target, rels, labels)

    def test_force_site_and_cleanup_changes(self):
        for key in ("vtable", "site", "unwrap_site", "lsda"):
            bad = copy.deepcopy(self.facts)
            if key in ("site", "unwrap_site"):
                bad[key]["column"] += 1
            else:
                bad[key] = flip(bytes.fromhex(bad[key]), 8).hex()
            with self.subTest(key=key), self.assertRaises(ValueError):
                api["verify"](self.im, bad)

    def test_both_method_bodies(self):
        for i, row in enumerate(self.facts["helpers"]):
            if row["address"] in api["METHODS"].values():
                bad = copy.deepcopy(self.facts["helpers"])
                bad[i]["source"] = flip(bytes.fromhex(row["source"]), 10).hex()
                with self.subTest(va=row["address"]), self.assertRaises(ValueError):
                    api["check_helpers"](self.im, bad)


if __name__ == "__main__":
    unittest.main()
