import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


def bits64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def run(data, rax=0, xmm0=0):
    machine = x86_115.Machine(None)
    machine.regs[x86_115.RAX] = rax
    machine.xmm[0] = xmm0
    machine.step(x86_115.decode(lambda va, n: (data + bytes(16))[:n], 0x1000))
    return machine


class Cvt32Tests(unittest.TestCase):
    """CVTTSD2SI/CVTSI2SD/CVTSI2SS without REX.W are 32-bit
    conversions; the shared interpreter halted on them instead
    of converting the low dword (zero-extending a 32-bit
    destination, indefinite 0x80000000 out of range)."""

    def test_cvttsd2si_r32(self):
        m = run(bytes.fromhex("f20f2cc0"), rax=(1 << 64) - 1,
                xmm0=bits64(-3.7))
        self.assertEqual(m.regs[x86_115.RAX], 0xFFFFFFFD)
        m = run(bytes.fromhex("f20f2cc0"), xmm0=bits64(3e9))
        self.assertEqual(m.regs[x86_115.RAX], 0x80000000)
        m = run(bytes.fromhex("f2480f2cc0"), xmm0=bits64(3e9))
        self.assertEqual(m.regs[x86_115.RAX], 3000000000)

    def test_cvtsi2sd_r32_ignores_high_bits(self):
        m = run(bytes.fromhex("f20f2ac0"), rax=0xDEADBEEF_FFFFFFFE)
        self.assertEqual(m.xmm[0] & ((1 << 64) - 1), bits64(-2.0))
        m = run(bytes.fromhex("f2480f2ac0"), rax=(1 << 64) - 2)
        self.assertEqual(m.xmm[0] & ((1 << 64) - 1), bits64(-2.0))

    def test_cvtsi2ss_r32_ignores_high_bits(self):
        m = run(bytes.fromhex("f30f2ac0"), rax=0xDEADBEEF_FFFFFFFE)
        expect = struct.unpack("<I", struct.pack("<f", -2.0))[0]
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, expect)


if __name__ == "__main__":
    unittest.main()
