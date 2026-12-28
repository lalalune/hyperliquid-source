"""32-bit scalar conversions in the shared x86 interpreter (#115).

CVTTSD2SI/CVTSI2SD/CVTSI2SS without REX.W operate on a 32-bit
general register or r/m32 source. The decoder recorded width 8 for
every form and the step refused the 32-bit encodings as unmodeled,
so a plain ``cvttsd2si eax, xmm1`` in target code halted the
reconstruction instead of truncating into EAX (zero-extending the
upper half), and ``cvtsi2sd xmm0, ecx`` never converted the signed
dword. The REX.W forms keep their 64-bit behaviour.
"""
import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def step(raw, setup):
    machine = x86_115.Machine(None)
    setup(machine)
    machine.step(x86_115.decode(window(raw), 0))
    return machine


class Cvt32Tests(unittest.TestCase):
    def test_cvttsd2si_32_truncates_and_zero_extends(self):
        # f2 0f 2c c1: cvttsd2si eax, xmm1
        machine = step([0xF2, 0x0F, 0x2C, 0xC1], lambda m: (
            setattr(m, "xmm", [0, x86_115.to_bits(-3.7)] + m.xmm[2:]),
            m.regs.__setitem__(x86_115.RAX, 0xDEADBEEF00000000)))
        self.assertEqual(machine.regs[x86_115.RAX], 0xFFFFFFFD)

    def test_cvttsd2si_32_indefinite_on_nan_and_overflow(self):
        for value in (float("nan"), float("inf"), 2147483648.0,
                      -2147483649.0):
            with self.subTest(value=value):
                machine = step([0xF2, 0x0F, 0x2C, 0xC1], lambda m, v=value:
                               m.xmm.__setitem__(1, x86_115.to_bits(v)))
                self.assertEqual(machine.regs[x86_115.RAX], 0x80000000)
        # The most negative in-range double still converts.
        machine = step([0xF2, 0x0F, 0x2C, 0xC1], lambda m:
                       m.xmm.__setitem__(1, x86_115.to_bits(-2147483648.0)))
        self.assertEqual(machine.regs[x86_115.RAX], 0x80000000)

    def test_cvtsi2sd_32_reads_signed_dword(self):
        # f2 0f 2a c1: cvtsi2sd xmm0, ecx; upper bits of RCX are not
        # part of the source, and the high qword of XMM0 is kept.
        def setup(m):
            m.regs[x86_115.RCX] = 0x12345678FFFFFFFD
            m.xmm[0] = 0xAABBCCDDEEFF0011 << 64
        machine = step([0xF2, 0x0F, 0x2A, 0xC1], setup)
        self.assertEqual(machine.xmm[0] & x86_115.MASK[8],
                         x86_115.to_bits(-3.0))
        self.assertEqual(machine.xmm[0] >> 64, 0xAABBCCDDEEFF0011)

    def test_cvtsi2ss_32_reads_signed_dword(self):
        # f3 0f 2a c1: cvtsi2ss xmm0, ecx; only the low dword of
        # XMM0 changes.
        def setup(m):
            m.regs[x86_115.RCX] = 0x1234567800000003
            m.xmm[0] = (1 << 128) - 1
        machine = step([0xF3, 0x0F, 0x2A, 0xC1], setup)
        want = struct.unpack("<I", struct.pack("<f", 3.0))[0]
        self.assertEqual(machine.xmm[0] & x86_115.MASK[4], want)
        self.assertEqual(machine.xmm[0] >> 32, (1 << 96) - 1)

    def test_rex_w_forms_stay_64_bit(self):
        # f2 48 0f 2c c1: cvttsd2si rax, xmm1
        machine = step([0xF2, 0x48, 0x0F, 0x2C, 0xC1], lambda m:
                       m.xmm.__setitem__(1, x86_115.to_bits(5000000000.9)))
        self.assertEqual(machine.regs[x86_115.RAX], 5000000000)
        # f2 48 0f 2a c1: cvtsi2sd xmm0, rcx
        machine = step([0xF2, 0x48, 0x0F, 0x2A, 0xC1], lambda m:
                       m.regs.__setitem__(x86_115.RCX,
                                          (1 << 64) - 5000000000))
        self.assertEqual(machine.xmm[0] & x86_115.MASK[8],
                         x86_115.to_bits(-5000000000.0))


if __name__ == "__main__":
    unittest.main()
