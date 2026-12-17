"""Static replay and malformed record controls for the proposer unwind packet."""
import copy
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-008-node115-consensus-high-proposer-unwind"


class ProposerUnwind(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = runpy.run_path(str(PACKET / "verify.py"))
        cls.packet = json.loads((PACKET / "records.json").read_bytes())

    def test_seven_records(self):
        self.api["replay"](self.packet)

    def test_substituted_header_and_range(self):
        for side, field in (("target", "index"), ("source", "range")):
            packet = copy.deepcopy(self.packet)
            obj = packet["records"][0][side]
            if field == "range":
                obj = obj["frame"]
            obj[field] += 1
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.api["replay"](packet)

    def test_no_swapped_landing_pad_or_personality(self):
        packet = copy.deepcopy(self.packet)
        scratch = next(r for r in packet["records"] if r["start"] == 0x54011a0)
        frame = scratch["source"]["frame"]
        frame["sites"][0][2] += 1
        with self.assertRaisesRegex(ValueError, "cleanup"):
            self.api["replay"](packet)
        frame["sites"][0][2] -= 1
        frame["personality"] = None
        with self.assertRaisesRegex(ValueError, "unwind mismatch"):
            self.api["replay"](packet)
