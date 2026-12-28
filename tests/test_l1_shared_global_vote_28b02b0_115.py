"""Controls for the RE-001 #3914 global vote tracker comparison."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-exchange-vote-115"


class GlobalVote(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = runpy.run_path(str(PACKET / "cleanup.py"))
        uc = cls.v["uc"]
        data = (ROOT / uc.TARGET).read_bytes()
        if sha256(data).hexdigest() != cls.v["SHA"]:
            raise ValueError("wrong node")
        cls.image = uc.Image(data, uc.TARGET_NAMES)
        cls.obj = json.loads((PACKET / "ordered.json").read_bytes())
        cls.obj.update(json.loads((PACKET / "metadata.json").read_bytes()))
        cls.expected = json.loads((PACKET / "cleanup.json").read_bytes())

    def test_calls_and_cleanup(self):
        result = self.v["report"](self.image, self.obj)
        self.assertEqual(result, self.expected)
        self.assertEqual(result["different_paths"], [48])
        self.assertEqual(sorted(map(len, result["copies"].values())), [5, 8, 27])
        self.assertEqual(sum(pc != load for pc, load, *_ in result["register_calls"]), 8)
        self.assertEqual(sum(pc != load for _, _, pc, load, _ in result["register_calls"]), 5)

    def test_all_field_positions(self):
        refs = deepcopy(self.obj["fields"])
        ins = self.v["decode"](bytes.fromhex(self.obj["body"]))
        for ref in refs:
            with self.subTest(offset=ref[0]):
                ref[0] += 1
                with self.assertRaises(ValueError):
                    self.v["sequence"](ins, self.obj["frame"], refs)
                ref[0] -= 1

    def test_register_load_and_helper_alias(self):
        for offset in (0x12ab, 0x14ad, 0x139):
            obj = deepcopy(self.obj)
            ref, = [row for row in obj["fields"] if row[0] == offset]
            ref[3] = "memcmp" if ref[1] == 9 else obj["fields"][1][3]
            with self.assertRaisesRegex(ValueError, "call or reaching definition"):
                self.v["report"](self.image, obj)

    def test_location_line_and_slot(self):
        for key in self.obj["locations"]:
            obj = deepcopy(self.obj)
            record = obj["locations"][key]
            code = bytearray.fromhex(record[0])
            code[16] ^= 1
            record[0] = code.hex()
            with self.assertRaisesRegex(ValueError, "Location mismatch"):
                self.v["report"](self.image, obj)
        obj = deepcopy(self.obj)
        refs = [r for r in obj["fields"] if r[1] == 2]
        refs[0][3], refs[-1][3] = refs[-1][3], refs[0][3]
        with self.assertRaisesRegex(ValueError, "Location mismatch"):
            self.v["report"](self.image, obj)

    def test_replacement_exception(self):
        start = self.v["START"]
        raw = self.image.body(start, self.v["END"]-start)
        frame = self.image.frame(start)
        calls, _ = self.v["sequence"](self.v["decode"](raw, start), frame)
        for pos in (0x14f2, 0x157a, 0x17c8, 0x17cd):
            with self.subTest(offset=pos):
                changed = bytearray(raw)
                changed[pos] ^= 1
                with self.assertRaisesRegex(ValueError, "replacement"):
                    self.v["replacement"](self.v["decode"](changed, start), frame, calls)
        obj = deepcopy(self.obj)
        row, = [row for row in obj["frame"]["sites"] if row[0] <= 0x15b6 < sum(row[:2])]
        row[2] = 0
        obj["sites"] = obj["frame"]["sites"]
        with self.assertRaisesRegex(ValueError, "cleanup call sequences"):
            self.v["report"](self.image, obj)

    def test_exchange_caller(self):
        log = subprocess.check_output([sys.executable, "-B", str(PACKET / "selector.py")],
                                      cwd=ROOT, text=True)
        self.assertEqual(log, (PACKET / "selector.log").read_text())
