"""RE-001 #3914. The ten differing bytes must stay visible in both probes."""
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-001-i3914-named-approval-3be7200"


class NamedApproval(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.packet = runpy.run_path(str(HERE / "compare.py"))
        cls.node = cls.packet["old"].target()[0]
        cls.code = (HERE / "unlinked.bin").read_bytes()
        cls.fields = json.loads((HERE / "records.json").read_text(encoding='utf-8'))["relocations"]

    def test_archived_compiler_output(self):
        subprocess.run([sys.executable, "-B", str(HERE / "compare.py")], check=True)
        result = self.packet["report"](self.node, self.code, self.fields)
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["outside_equal"], 1772)
        self.assertEqual(result["outside_total"], 1782)

    def test_timestamp_copy(self):
        # Redirect the source, destination, or register of the four-byte move.
        for off in (0x5D5, 0x5D9, 0x5D7):
            with self.subTest(off=hex(off)):
                corrupt = bytearray(self.code)
                corrupt[off] ^= 8
                with self.assertRaisesRegex(ValueError, "timestamp"):
                    self.packet["copy_steps"](bytes(corrupt))

    def test_wrong_field_or_new_instruction_difference(self):
        for pos, kind, add, sym in self.fields:
            bad = [[p + int(p == pos), k, a, s] for p, k, a, s in self.fields]
            with self.assertRaisesRegex(ValueError, "relocation sites"):
                self.packet["report"](self.node, self.code, bad)
        corrupt = bytearray(self.code)
        corrupt[0x20] ^= 1
        with self.assertRaisesRegex(ValueError, "compiler residue"):
            self.packet["report"](self.node, bytes(corrupt), self.fields)

    def test_three_compiled_functions(self):
        subprocess.run([sys.executable, "-B", str(HERE / "link.py")], check=True)

    def test_reject_unwind_and_child_corruption(self):
        packet = runpy.run_path(str(HERE / "link.py"))
        target = packet["uw"].load_target()
        rows = {int(k): v for k, v in json.loads((HERE / "link.json").read_text(encoding='utf-8')).items()}
        start = packet["APPROVE"]
        for key, message in (("fde", "placed frame"), ("lsda", "exception table")):
            row = rows[start].copy()
            raw = bytearray.fromhex(row[key])
            raw[24] ^= 1
            row[key] = raw.hex()
            with self.assertRaisesRegex(ValueError, message):
                packet["unwind"](start, row, target)
        child = packet["INSERT"]
        bad = {**rows, child: {**rows[child], "symbol": rows[packet["VACANT"]]["symbol"]}}
        with self.assertRaisesRegex(ValueError, "direct edge"):
            packet["bind"](bad, target)
