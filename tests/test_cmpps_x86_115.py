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


def run(raw, xmm0=0, xmm1=0):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def pack(*values):
    return sum(f32(value) << (32 * index) for index, value in enumerate(values))



class CmpPsTests(unittest.TestCase):
    def test_cmpps_eq_and_lt(self):
        # 0f c2 c1 00: cmpps xmm0, xmm1, 0 (eq); imm8 1 is lt
        src, dst = pack(1.0, 2.0, 3.0, 4.0), pack(1.0, 3.0, 2.0, 4.0)
        self.assertEqual(run([0x0F, 0xC2, 0xC1, 0], dst, src).xmm[0],
                         0xFFFFFFFF | 0xFFFFFFFF << 96)
        self.assertEqual(run([0x0F, 0xC2, 0xC1, 1], dst, src).xmm[0],
                         0xFFFFFFFF << 64)

    def test_cmpps_unordered_and_ordered(self):
        nan = 0x7FC00001
        got = run([0x0F, 0xC2, 0xC1, 3], nan, pack(1.0, 0.0, 0.0, 0.0)).xmm[0]
        self.assertEqual(got & 0xFFFFFFFF, 0xFFFFFFFF)
        got = run([0x0F, 0xC2, 0xC1, 7], nan, pack(1.0, 0.0, 0.0, 0.0)).xmm[0]
        self.assertEqual(got & 0xFFFFFFFF, 0)

    def test_cmpss_scalar_keeps_upper_lanes(self):
        # f3 0f c2 c1 02: cmpss xmm0, xmm1, 2 (le)
        got = run([0xF3, 0x0F, 0xC2, 0xC1, 2], pack(5.0, 9.0, 9.0, 9.0),
                  pack(6.0, 0.0, 0.0, 0.0)).xmm[0]
        self.assertEqual(got, 0xFFFFFFFF | pack(0.0, 9.0, 9.0, 9.0))


    def test_cmpss_memory_operand_reads_only_m32(self):
        # f3 0f c2 03 00: cmpss xmm0, [rbx], 0 (eq), with the m32
        # operand ending exactly at the heap boundary: a 16-byte
        # vector read would over-read 12 bytes past the region.
        machine = x86_115.Machine(None)
        addr = x86_115.HEAP_BASE + x86_115.HEAP_SIZE - 4
        machine.regs[x86_115.RBX] = addr
        machine.memory.write(addr, 4, f32(1.0))
        machine.xmm[0] = pack(1.0, 9.0, 9.0, 9.0)
        row = x86_115.decode(window([0xF3, 0x0F, 0xC2, 0x03, 0]), 0)
        self.assertEqual(row.width, 4)
        machine.step(row)
        self.assertEqual(machine.xmm[0],
                         0xFFFFFFFF | pack(0.0, 9.0, 9.0, 9.0))


if __name__ == "__main__":
    unittest.main()
