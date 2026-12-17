"""Placement controls for the node #115 dedicated bincode-fork CGU. Nothing captured executes."""
import copy
import json
from pathlib import Path
import runpy
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

PACKET = ROOT / "research/work-items/RE-005-node115-bincode-fork-cgu-reloc-placements"


class CguPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = runpy.run_path(str(PACKET / "rebuild.py"))
        cls.image = cls.v["Image"]((ROOT / cls.v["TARGET"]).read_bytes())
        cls.facts = json.loads((PACKET / "facts.json").read_bytes())
        cls.bodies = (PACKET / "source-code.bin").read_bytes()
        cls.committed = json.loads((PACKET / "linked-comparison.json").read_bytes())

    def placer(self, facts):
        return self.v["Placer"](self.image, facts, self.bodies)

    def test_committed_report_and_controls(self):
        report, linked = self.v["link"](self.image, self.facts, self.bodies)
        counts = self.v["controls"](self.image, report, linked)
        self.assertEqual(self.committed, json.loads(self.v["dump"]({**report, "controls": counts})))
        self.assertEqual((PACKET / "linked-code.bin").read_bytes(), linked)
        self.assertEqual((18, 7366, 201), tuple(report["summary"][k] for k in ("raw_equal_windows", "bytes", "placed")))

    def test_windows_and_drop_glue_cover_the_cgu(self):
        low, high = self.v["CGU"]
        starts = [a for a in self.image.starts if low <= a < high]
        mine = [int(w["start"], 16) for w in self.committed["windows"]]
        self.assertEqual(starts, sorted(mine + [self.v["ALREADY_RAW"]]))
        self.assertEqual(7575, sum(self.image.ends[a] - a for a in starts))

    def test_registry_bodies_are_the_linked_ones(self):
        rows = byte_progress.load_registry(ROOT)["windows"]
        by_start = {r["start"]: r for r in rows}
        for w in self.committed["windows"]:
            row = by_start[int(w["start"], 16)]
            self.assertIsNone(row["relocations"])
            self.assertEqual(w["target_sha256"], row["source"]["body_sha256"])

    def test_signed_seconds_do_not_fit_the_vtable_block(self):
        """A signed formatter has no home among the 19 functions of this CGU."""
        facts = copy.deepcopy(self.facts)
        seconds = next(f for f in facts["functions"] if f["symbol"].startswith("_RNvXsX_") and "3numy" in f["symbol"])
        table = self.committed["evidence"]["relro_order"].index("0x64032a8")
        self.assertEqual([dict(offset=24, function=seconds["symbol"])], facts["relro"][table]["pointers"])
        other = next(f for f in facts["functions"] if "3numm" in f["symbol"])
        facts["relro"][table]["pointers"][0]["function"] = other["symbol"]
        with self.assertRaisesRegex(ValueError, "relro table"):
            self.placer(facts).relro

    def test_changed_name_order_is_rejected(self):
        facts = copy.deepcopy(self.facts)
        facts["rodata"][1], facts["rodata"][2] = facts["rodata"][2], facts["rodata"][1]
        with self.assertRaisesRegex(ValueError, "rodata section"):
            self.placer(facts).rodata

    def test_changed_jump_table_is_rejected(self):
        facts = copy.deepcopy(self.facts)
        facts["rodata"][0]["labels"][5] += 1
        with self.assertRaisesRegex(ValueError, "jump table"):
            self.placer(facts).rodata

    def test_wrong_core_content_is_rejected(self):
        facts = copy.deepcopy(self.facts)
        symbol = next(s for s, c in facts["core_data"].items() if c == b", ".hex())
        facts["core_data"][symbol] = b"; ".hex()
        with self.assertRaises(ValueError):
            self.placer(facts).core_data

    def test_corrupt_body_is_rejected(self):
        bad = bytearray(self.bodies)
        bad[0] ^= 1
        with self.assertRaises(ValueError):
            self.v["link"](self.image, self.facts, bytes(bad))


if __name__ == "__main__":
    unittest.main()
