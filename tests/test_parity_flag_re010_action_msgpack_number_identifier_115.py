import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re010_action_msgpack_number_identifier_115 as target  # noqa: E402


class ParityFlagTests(unittest.TestCase):
    def make_machine(self):
        m = target.Machine.__new__(target.Machine)
        m.flags = dict(z=0, c=0, s=0, o=0, p=0)
        return m

    def test_setf_computes_low_byte_even_parity_and_cond_jp_jnp(self):
        for w in (8, 16, 32, 64):
            mask = (1 << w) - 1
            for kind, pairs in (
                ("logic", ((0, None), (1, None), (3, None), (0xFF, None), (0x101, None), (0x103, None))),
                ("add", ((0, 0), (1, 0), (1, 2), (0x7F, 1), (0x100, 1), (0x100, 3))),
                ("sub", ((0, 0), (2, 1), (4, 1), (0x101, 0), (0x103, 0), (0, 1))),
            ):
                for a, b in pairs:
                    with self.subTest(w=w, kind=kind, a=hex(a), b=b):
                        m = self.make_machine()
                        if kind == "logic":
                            r = m.setf(w, a, kind="logic")
                        elif kind == "add":
                            r = m.setf(w, a + b, a & mask, b & mask, "add")
                        else:
                            r = m.setf(w, a - b, a & mask, b & mask, "sub")
                        expected_pf = bin(r & 0xFF).count("1") % 2 == 0
                        self.assertEqual(m.flags["p"], int(expected_pf))
                        self.assertIs(m.cond(10), expected_pf)
                        self.assertIs(m.cond(11), not expected_pf)


if __name__ == "__main__":
    unittest.main()
