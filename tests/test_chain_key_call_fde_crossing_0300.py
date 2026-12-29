from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re015_chain_key_context_115 as subject


class KeyWritePrefixFdeTests(unittest.TestCase):
    def _run(self, fde_end):
        marker = 0x1000
        call = marker + 49
        literal = call - 25
        raw = (
            b"\xc6\x04\x02\xb0\x48\xff\xc0\x49\x89\x46\x10"
            b"\x48\x29\xc1\x48\x83\xf9\x0f\x0f\x86"
            + struct.pack("<i", 0)
            + b"\x0f\x10\x05"
            + struct.pack("<i", 0x455A90 - (literal + 7))
            + b"\x0f\x11\x04\x02\x48\x83\xc0\x10\x49\x89\x46\x10"
            b"\x48\x89\xe7\x4c\x89\xf2"
        )
        self.assertEqual(len(raw), 49)
        return subject._key_write_prefix(
            raw, {"offset": 0, "address": marker}, call,
            {"start": marker, "end": fde_end})

    def test_call_crossing_fde_end_is_refused(self):
        # The serializer call is 5 bytes at call_site; an FDE ending
        # at or inside it does not contain the sequence.
        for end in (0x1000 + 49, 0x1000 + 53):
            with self.subTest(end=end), self.assertRaisesRegex(
                    ValueError, "outside its FDE"):
                self._run(end)

    def test_call_fully_inside_fde_is_accepted(self):
        result = self._run(0x1000 + 54)
        self.assertEqual(result["serializer_call_site"], 0x1000 + 49)


if __name__ == "__main__":
    unittest.main()
