"""Offline corruption controls for the four #115 proposer sort helpers."""
import copy
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-008-node115-consensus-high-proposer-pivots"


class ProposerPivots(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = runpy.run_path(str(PACKET / "verify.py"))
        cls.packet = json.loads((PACKET / "records.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()

    def test_node_and_archive(self):
        self.assertEqual(len(self.packet["edges"]), 28)
        self.assertEqual(len(self.bodies), 2016)
        self.api["replay"](self.packet, self.bodies)

    def test_reject_missing_edge(self):
        altered = copy.deepcopy(self.packet)
        altered["edges"].pop()
        with self.assertRaisesRegex(ValueError, "proposer paths"):
            self.api["replay"](altered, self.bodies)

    def test_reject_relocation_substitution(self):
        for row in self.packet["records"]:
            src = self.bodies[row["source_offset"]:][:row["end"]-row["start"]]
            for key, value in (("kind", 4), ("symbol", "memcpy"), ("addend", 0), ("offset", 1)):
                changed = copy.deepcopy(row)
                changed["relocations"][0][key] = value
                with self.subTest(start=row["start"], key=key), self.assertRaises(ValueError):
                    self.api["compare"](changed, src, bytes.fromhex(row["target_hex"]))

    def test_recursive_call_is_unmasked(self):
        for row in self.packet["records"][:2]:
            target = bytearray.fromhex(row["target_hex"])
            target[59] ^= 1
            with self.assertRaisesRegex(ValueError, "recursive call"):
                self.api["check_body"](row["start"], target, row["start"], 0x64dfb50, row["relocations"])
