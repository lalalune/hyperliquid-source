import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re010_tagged_content_visitor_115 as tagged  # noqa: E402
import transport_peer_count_115 as peer  # noqa: E402


def expected(op, value, bits, count):
    mask = (1 << bits) - 1
    value &= mask
    if op == "shl":
        result = (value << count) & mask
        cf = bool(value >> (bits - count) & 1) if count <= bits else False
    else:
        result = value >> count if count < bits else 0
        cf = bool(value >> (count - 1) & 1) if count <= bits else False
    of = None
    if count == 1:
        of = (bool(result >> (bits - 1)) != cf) if op == "shl" else bool(value >> (bits - 1))
    return result, cf, of


class ShiftCfOfTests(unittest.TestCase):
    def run_peer(self, op, value, width, count, flags):
        m = peer.Machine.__new__(peer.Machine)
        m.regs = [0] * 16
        m.regs[0] = value
        m.f = dict(zip("czsop", flags))
        m.step(peer.Insn(0, 3, "shift", a=("r", 0), b=("i", count), width=width, cc=op))
        return m

    def run_tagged(self, value, bits, count, flags):
        m = tagged.Machine.__new__(tagged.Machine)
        m.r = [0] * 16
        m.r[0] = value
        m.flags = dict(zip("czso", flags))
        ins = tagged.Insn()
        ins.op, ins.a, ins.b, ins.w = "shl", ("r", 0), count, bits
        m.step(ins, 0)
        return m

    def test_peer_shl_shr_set_cf_of(self):
        for width in (2, 4, 8):
            bits = 8 * width
            mask = (1 << bits) - 1
            for op in ("shl", "shr"):
                for value in (0, 1, mask, 1 << (bits - 1), (1 << (bits - 1)) - 1):
                    for count in (1, 2, bits - 1, bits, bits + 1):
                        if count > (63 if width == 8 else 31):
                            continue
                        with self.subTest(op=op, width=width, value=value, count=count):
                            m = self.run_peer(op, value, width, count, (None,) * 5)
                            result, cf, of = expected(op, value, bits, count)
                            self.assertEqual(m.regs[0] & mask, result)
                            self.assertEqual(m.f["c"], int(cf))
                            if of is not None:
                                self.assertEqual(m.f["o"], int(of))
                            self.assertEqual(m.f["z"], int(result == 0))
                            self.assertEqual(m.f["s"], int(bool(result >> (bits - 1))))
                            self.assertEqual(m.cond("b"), cf)

    def test_tagged_shl_sets_cf_of_and_masks_count(self):
        for bits in (16, 32, 64):
            mask = (1 << bits) - 1
            for value in (0, 1, mask, 1 << (bits - 1), (1 << (bits - 1)) - 1):
                for count in (1, 2, bits - 1, bits, bits + 4):
                    if count > (63 if bits == 64 else 31):
                        continue
                    with self.subTest(bits=bits, value=value, count=count):
                        m = self.run_tagged(value, bits, count, (None,) * 4)
                        result, cf, of = expected("shl", value, bits, count)
                        self.assertEqual(m.r[0] & mask, result)
                        self.assertEqual(m.flags["c"], int(cf))
                        if of is not None:
                            self.assertEqual(m.flags["o"], int(of))
                        self.assertEqual(m.flags["z"], int(result == 0))
                        self.assertEqual(m.flags["s"], int(bool(result >> (bits - 1))))

    def test_masked_count_zero_preserves_flags(self):
        # imm 32 on a 32-bit operand masks to 0: operand and flags untouched.
        m = self.run_peer("shl", 0x80, 4, 32, (1, 0, 1, 0, 1))
        self.assertEqual((m.regs[0], m.f), (0x80, dict(c=1, z=0, s=1, o=0, p=1)))
        m = self.run_peer("shr", 0x80, 4, 32, (1, 0, 1, 0, 1))
        self.assertEqual((m.regs[0], m.f), (0x80, dict(c=1, z=0, s=1, o=0, p=1)))
        m = self.run_tagged(0x100000080, 32, 32, (1, 0, 1, 0))
        self.assertEqual((m.r[0], m.flags), (0x80, dict(c=1, z=0, s=1, o=0)))
        m = self.run_tagged(0x80, 64, 64, (1, 0, 1, 0))
        self.assertEqual((m.r[0], m.flags), (0x80, dict(c=1, z=0, s=1, o=0)))


if __name__ == "__main__":
    unittest.main()
