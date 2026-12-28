"""Offline #115 checks for RE-012 #3927 freeze writer."""
import copy
import json
from pathlib import Path
import runpy
import unittest

P = Path(__file__).resolve().parents[1] / "research/work-items/RE-012-i3927-freeze-writer-placement"
V = runpy.run_path(str(P / "verify.py"))


class FreezeWriterPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = V["U"].load_target()
        cls.saved = json.loads((P / "records.json").read_bytes())
        cls.item = cls.saved["compiler"]

    def test_bindings_unwind_and_replay(self):
        self.assertEqual(self.saved["target_sha256"], V["U"].SHA256)
        body, row = V["place"](self.image, self.item)
        self.assertEqual(body, (P/"placed.bin").read_bytes())
        self.assertEqual(self.saved["records"], [row])
        self.assertEqual((len(row["fields"]), row["fixed_equal"], len(row["raw_differences"])),
                         (70, 1968, 268))
        self.assertEqual(V["replay"](self.image, self.item, body), [168, 60, 188])
        self.assertEqual(self.saved["replay"], [168, 60, 188])
        window, = [r for r in json.loads(V["SHARD"].read_bytes())["windows"] if r["start"] == V["START"]]
        self.assertEqual(window["source"]["body_sha256"], row["sha256"])
        self.assertEqual(window["prior_candidate"]["source"]["length"], 2261)

    def test_each_relocation_and_report_member(self):
        for n in range(70):
            item = copy.deepcopy(self.item)
            item["fields"][n]["offset"] += 1
            with self.assertRaisesRegex(ValueError, "field position"):
                V["place"](self.image, item)
        for key, value in (("addend", -4), ("kind", 9), ("symbol", "sampler4MODE")):
            item = copy.deepcopy(self.item)
            field = next(f for f in item["fields"] if f["addend"] == 20)
            field[key] = value
            with self.assertRaisesRegex(ValueError, "symbol, kind or addend"):
                V["place"](self.image, item)

    def test_non_relocation_and_cleanup_controls(self):
        for at, message in ((0x577, "placed bytes"), (0x87d, "placed bytes"), (50, "field position")):
            raw = bytearray.fromhex(self.item["body"])
            raw[at] ^= 1
            with self.assertRaisesRegex(ValueError, message):
                V["place"](self.image, dict(self.item, body=raw.hex()))
        for field in ("lsda", "cfa"):
            item = copy.deepcopy(self.item)
            item["unwind"][field] += "00"
            with self.assertRaisesRegex(ValueError, "extent or unwind"):
                V["place"](self.image, item)
        with self.assertRaisesRegex(ValueError, "extent or unwind"):
            V["place"](self.image, V["PLAIN"])
        with self.assertRaisesRegex(ValueError, "post-ThinLTO"):
            V["B"]["lower"]("")
