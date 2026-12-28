"""RE-001 #3906. Node #115 alert retry evidence and corruption controls."""
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-001-i3906-alert-retry"
p = runpy.run_path(str(HERE / "replay.py"))


class AlertRetry(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = p["uc"].load_target()

    def setUp(self):
        self.doc = json.loads((HERE / "records.json").read_bytes())

    def test_both_polls_and_all_six_destructors(self):
        actual = p["compare"](self.doc, self.image)
        self.assertEqual(actual, json.loads((HERE / "comparison.json").read_bytes()))

    def corrupt_data(self, address, why):
        def changed(image, addr, size):
            raw = bytearray(p["data"](image, addr, size))
            if addr <= address < addr + size:
                raw[address - addr] ^= 1
            return bytes(raw)

        with patch.dict(p["compare"].__globals__, data=changed):
            with self.assertRaisesRegex(ValueError, why):
                p["compare"](self.doc, self.image)

    def test_corrupted_last_delay(self):
        self.corrupt_data(0x451F5F, "delays")

    def test_corrupted_repeat_resume(self):
        self.corrupt_data(0x4686A4 + 5*4, "resume states")

    def test_corrupted_timer_drop_entry(self):
        self.corrupt_data(0x467DBC + 4*4, "drop states")

    def test_length_byte_is_not_a_newline(self):
        original = bytes.fromhex(self.doc["template"])
        altered = original.replace(b"\x0a last err ", b"\x0b\n last err ")
        self.assertNotEqual(original, altered)
        self.doc["template"] = altered.hex()
        with self.assertRaisesRegex(ValueError, "exhaustion template"):
            p["compare"](self.doc, self.image)

    def test_replacing_the_previous_error_before_its_release(self):
        # Replace the indirect call at the repeat failure edge with two nops.
        original = self.image.body

        def changed(a, n):
            raw = bytearray(original(a, n))
            if a == 0x15A6680:
                offset = 0x15A8239-a
                raw[offset:offset+2] = b"\x90\x90"
            return bytes(raw)

        with patch.object(self.image, "body", side_effect=changed):
            with self.assertRaisesRegex(ValueError, "retry instruction 0x15a8239"):
                p["poll"](self.image, False)

    def test_wrong_request_drop(self):
        retry = self.doc["rows"][1]
        retry["names"][1] = retry["names"][2]
        with self.assertRaisesRegex(ValueError, "drop role"):
            p["verify_drops"](self.doc, self.image)

    def test_bad_table_addend(self):
        self.doc["rows"][1]["addends"][0] = 0
        with self.assertRaisesRegex(ValueError, "field"):
            p["verify_drops"](self.doc, self.image)
