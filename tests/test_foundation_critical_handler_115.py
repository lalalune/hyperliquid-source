"""Critical-message accounting and delivery controls for node #115."""
import json
import lzma
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock

HERE = Path(__file__).resolve().parents[1]/"research/work-items/RE-001-i3906-critical-handler-accounting"
probe = runpy.run_path(str(HERE/"replay.py"))


class CriticalHandler(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["uc"].load_target()
        cls.doc = json.loads((HERE/"records.json").read_bytes())
        cls.saved = json.loads((HERE/"observed.json").read_bytes())
        cls.trace = lzma.decompress((HERE/"trace.txt.xz").read_bytes())

    def test_observations_and_trace(self):
        observed = probe["compare"](self.doc, self.image, self.trace)
        self.assertEqual(observed, self.saved)
        self.assertEqual(observed["flow"]["tags"], [0, 5, 9, 13, 14, 15, 18])
        self.assertEqual(observed["probe"]["lines"], 40960)
        self.assertEqual(observed["probe"]["counts"]["selected"], 210)

    def test_instruction_corruption(self):
        for pc in [0x15449ED, 0x1509FA4, 0x150A1A5, 0x150A1E5, 0x150A1ED,
                   0x150A37B, 0x150A40E, 0x150A5CC, 0x150A949, 0x150AA5D]:
            encoded = bytes.fromhex(self.saved["flow"]["instructions"][hex(pc)][0])

            def body(a, n):
                code = bytearray(self.image.body(a, n))
                if a <= pc < a+n:
                    code[pc-a+len(encoded)-1] ^= 1
                return bytes(code)

            with self.subTest(pc=hex(pc)), self.assertRaisesRegex(ValueError, f"instruction {pc:#x}"):
                probe["observations"](Mock(wraps=self.image, body=body))

    def test_wrong_reserve(self):
        slots = {**self.image.slots, 0x64E1128: hex(0x1556CB0)}
        image = Mock(wraps=self.image, slots=slots, data=self.image.data,
                     secs=self.image.secs, fdes=self.image.fdes)
        with self.assertRaises(ValueError):
            probe["maps"](image, self.doc)

    def test_wrong_outcomes(self):
        for before, after in [(b"mcpr +B", b"mcpr +A"), (b"mpr -", b"mp -"),
                              (b"md0", b"md1"), (b"m C5", b"m C4")]:
            with self.subTest(before=before), self.assertRaisesRegex(ValueError, "trace"):
                probe["check_trace"](self.trace.replace(before, after, 1), self.saved["flow"])
