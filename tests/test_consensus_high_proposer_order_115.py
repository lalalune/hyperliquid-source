"""Offline replay of the #115 proposer sort packet without rebuilding Cargo."""
import copy
import json
import runpy
import unittest
from pathlib import Path

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-008-node115-consensus-high-proposer-order"


class ProposerOrder(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = runpy.run_path(str(PACKET / "verify.py"))
        cls.records = json.loads((PACKET / "records.json").read_text())["records"]
        cls.bodies = (PACKET / "bodies.bin").read_bytes()

    def test_complete_comparison(self):
        self.assertEqual(len(self.bodies), 821)
        self.assertEqual([r["start"] for r in self.records], [0x53ddc30, 0x53eaec0])
        self.api["replay"](self.records, self.bodies)

    def test_wrong_kind_symbol_and_addend(self):
        for key, value in (("kind", 4), ("symbol", "memcpy"), ("addend", 0)):
            with self.subTest(key=key):
                row = copy.deepcopy(self.records[0])
                row["relocations"][0][key] = value
                with self.assertRaises(ValueError):
                    self.api["validate_body"](row, self.bodies[:440], "source")

    def test_wrong_got_and_truncated_body(self):
        row = self.records[1]
        body = self.bodies[440:]
        for side in ("source", "target"):
            data = body if side == "source" else bytes.fromhex(row["target_hex"])
            with self.subTest(side=side):
                for corrupted in (data[:-1], data[:171] + bytes(4) + data[175:]):
                    with self.assertRaises(ValueError):
                        self.api["validate_body"](row, corrupted, side)
