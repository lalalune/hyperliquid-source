import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_wire_vote_weight_writer_115 as target  # noqa: E402


class ParityFlagTests(unittest.TestCase):
    """PF (even parity of low result byte) + JP/JNP per Intel SDM.

    Regression: Machine kept ZF/CF/SF/OF only, decode rejected
    cmovp/setp and had no jp/jnp forms, so parity branches faulted.
    """

    def test_pf_from_setflags(self):
        for result, pf in [(3, True), (2, False), (0xFF00, True),
                           (0x101, False), (0, True), (0x80, False)]:
            with self.subTest(result=hex(result)):
                m = target.Machine(None, {})
                m.setflags(result, 8)
                self.assertIs(m.pf, pf)
                self.assertIs(m.cc(10), pf)       # jp/cmovp/setp
                self.assertIs(m.cc(11), not pf)   # jnp

    def test_decode_maps_and_init(self):
        m = target.Machine(None, {})
        self.assertIs(m.pf, False)
        self.assertEqual(target.JCC8[0x7A], "jp")
        self.assertEqual(target.JCC8[0x7B], "jnp")
        self.assertEqual(target.JCC32[0x0F8A], "jp")
        self.assertEqual(target.JCC32[0x0F8B], "jnp")
        self.assertEqual(target.JCC_CC["jp"], 10)
        self.assertEqual(target.JCC_CC["jnp"], 11)


if __name__ == "__main__":
    unittest.main()
