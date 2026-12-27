import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import transport_hpack_encode_115 as target  # noqa: E402

def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, n: data[va - 0x1000:va - 0x1000 + n]

def make():
    machine = target.Machine.__new__(target.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    machine.df = False
    return machine

def make_mem():
    machine = make()
    machine.memory = target.Memory(None)
    machine.regs[target.RSP] = target.STACK_TOP
    return machine

def lanes(value, size):
    return [(value >> shift) & ((1 << (8 * size)) - 1)
            for shift in range(0, 128, 8 * size)]

def pack(values, size):
    return sum((value & ((1 << (8 * size)) - 1)) << (8 * size * index)
               for index, value in enumerate(values))

import struct as _struct


def _singles(values):
    return sum(_struct.unpack("<I", _struct.pack("<f", value))[0]
               << (32 * index) for index, value in enumerate(values))


def _doubles(values):
    return sum(_struct.unpack("<Q", _struct.pack("<d", value))[0]
               << (64 * index) for index, value in enumerate(values))


class CvtpiTests(unittest.TestCase):
    def test_cvtpi2ps_preserves_upper(self):
        machine = make()
        machine.xmm[1] = 0xAABB << 64
        machine.xmm[2] = pack([0xFFFFFFFD, 7, 9, 9], 4)
        row = target.decode(window([0x0F, 0x2A, 0xCA]), 0x1000)
        self.assertEqual(row.op, "cvtpi2ps")
        machine.step(row)
        self.assertEqual(machine.xmm[1],
                         (0xAABB << 64) | _singles([-3.0, 7.0]))

    def test_cvttps2pi_truncates(self):
        machine = make()
        machine.xmm[2] = _singles([3.9, -2.9])
        row = target.decode(window([0x0F, 0x2C, 0xCA]), 0x1000)
        self.assertEqual(row.op, "cvttps2pi")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [3, 0xFFFFFFFE, 0, 0])

    def test_cvtpd2pi_rounds_half_even(self):
        machine = make()
        machine.xmm[2] = _doubles([2.5, 3.5])
        row = target.decode(window([0x66, 0x0F, 0x2D, 0xCA]), 0x1000)
        self.assertEqual(row.op, "cvtpd2pi")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4), [2, 4, 0, 0])

if __name__ == "__main__":
    unittest.main()
