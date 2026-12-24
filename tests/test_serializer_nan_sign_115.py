"""Signed-NaN rendering in the node #115 value serializer (RE-001).

Kind 10 reads the raw f64 at *value and snprintf_string 0x60ba450
hands it to vsnprintf@GLIBC with "%f" (literal 0x432165). glibc
prints "-nan" for a NaN whose sign bit is set, which is the
default QNaN x86 SSE arithmetic produces (e.g. 0.0 / 0.0); Python's
"%f" drops the sign for both spellings.
"""

from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from serializer_115 import format_double, serialize

NEG_NAN = struct.unpack("<d", struct.pack("<Q", 0xFFF8000000000000))[0]
POS_NAN = struct.unpack("<d", struct.pack("<Q", 0x7FF8000000000000))[0]


class SerializerNanSignTest(unittest.TestCase):
    def test_negative_nan(self):
        self.assertEqual(serialize(10, NEG_NAN), (True, "-nan"))
        self.assertEqual(format_double(NEG_NAN), "-nan")

    def test_other_values_unchanged(self):
        for value, text in ((POS_NAN, "nan"), (float("inf"), "inf"),
                            (float("-inf"), "-inf"), (-0.0, "-0.000000"),
                            (0.0, "0.000000"), (1.5, "1.500000")):
            self.assertEqual(serialize(10, value), (True, text))


if __name__ == "__main__":
    unittest.main()
