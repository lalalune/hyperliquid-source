import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_lz4_stream_api_115 as a  # noqa: E402
import transport_peer_count_115 as b  # noqa: E402


class ShiftOfUndefCountGt1Tests(unittest.TestCase):
    """OF is defined only for a masked shift/rotate count of 1
    (Intel SDM). For count > 1 it is undefined: it must be
    poisoned to None (not left as a definite 0 or a stale value)
    and OF-reading conditions (o/no/l/ge/le/g) must halt instead
    of consuming it. Count-1 definitions and count-0 flag
    preservation are unchanged."""

    def test_lz4_stream_api(self):
        def run(count, of=1):
            m = object.__new__(a.Machine)
            m.regs = [0] * 16; m.regs[0] = 1 << 62
            m.flags = dict(zf=0, sf=0, cf=0, of=of, pf=0)
            m.step(a.Insn(0x1000, 4, "shl", 64, ("r", 0), None, count))
            return m
        m = run(2)
        self.assertIsNone(m.flags["of"])
        for cc in ("o", "no", "l", "ge", "le", "g"):
            with self.assertRaises(a.Fault):
                m.cond(cc)
        self.assertIn(m.cond("e"), (0, 1))
        m = run(1)
        self.assertEqual(m.flags["of"], 1)
        self.assertEqual(m.cond("o"), 1)
        m = run(0)
        self.assertEqual(m.flags["of"], 1)
        self.assertEqual(m.regs[0], 1 << 62)

    def test_peer_count(self):
        def run(count, of=1):
            m = object.__new__(b.Machine)
            m.regs = [0] * 16; m.regs[0] = 1 << 62
            m.xmm = [0] * 16
            m.f = dict(c=0, z=0, s=0, o=of, p=0)
            m.mem = b.Memory()
            ins = b.Insn(0x1000, 4, "shift", ("r", 0), ("i", count), 8, "rol")
            m.step(ins)
            return m
        m = run(2)
        self.assertIsNone(m.f["o"])
        for cc in ("o", "no", "l", "ge", "le", "g"):
            with self.assertRaises(b.Fault):
                m.cond(cc)
        self.assertIn(m.cond("e"), (True, False))
        m = run(1)
        self.assertEqual(m.f["o"], 1)
        self.assertIs(m.cond("o"), 1)
        m = run(0)
        self.assertEqual(m.f["o"], 1)
        self.assertEqual(m.regs[0], 1 << 62)


if __name__ == "__main__":
    unittest.main()
