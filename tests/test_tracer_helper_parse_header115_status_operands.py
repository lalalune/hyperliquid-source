import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import tracer_helper_parse_header115 as m


class _I(int):
    pass


class _B(bytes):
    def __bytes__(self):
        return b"LIED"


class StatusOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for code, message in ((True, b""), (_I(5), b""), ("1", b""),
                              (1.0, b""), (None, b""),
                              (1, 3), (1, [65]), (1, _B(b"real")),
                              (1, "x"), (1, None)):
            with self.assertRaises(
                    ValueError, msg=repr((code, message))):
                m.Status(code, message)

    def test_well_formed_preserved(self):
        self.assertTrue(m.Status().ok())
        st = m.Status(m.K_CORRUPTION, b"bad")
        self.assertEqual(st.code, m.K_CORRUPTION)
        self.assertEqual(st.message, b"bad")
        self.assertEqual(
            m.Status(1, bytearray(b"ab")).message, b"ab")
        self.assertEqual(
            m.Status(1, memoryview(b"ab")).message, b"ab")
        status, version = m.parse_version_str(b"1.0.0")
        self.assertTrue(status.ok())
        self.assertEqual(version, 100)


if __name__ == "__main__":
    unittest.main()
