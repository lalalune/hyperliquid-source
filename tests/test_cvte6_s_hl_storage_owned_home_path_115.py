import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import hl_storage_owned_home_path_115 as target  # noqa: E402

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


def _doubles(values):
    return sum(_struct.unpack("<Q", _struct.pack("<d", value))[0]
               << (64 * index) for index, value in enumerate(values))


class CvtE6Tests(unittest.TestCase):
    def test_cvttpd2dq_truncates(self):
        machine = make()
        machine.xmm[1] = (1 << 100) | 7
        machine.xmm[2] = _doubles([3.9, -2.9])
        row = target.decode(window([0x66, 0x0F, 0xE6, 0xCA]), 0x1000)
        self.assertEqual(row.op, "cvttpd2dq")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [3, 0xFFFFFFFE, 0, 0])

    def test_cvtpd2dq_rounds_half_even(self):
        machine = make()
        machine.xmm[2] = _doubles([2.5, 3.5])
        machine.step(target.decode(
            window([0xF2, 0x0F, 0xE6, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 4), [2, 4, 0, 0])

    def test_cvtdq2pd_widens(self):
        machine = make()
        machine.xmm[2] = pack([0xFFFFFFFD, 7, 9, 9], 4)
        row = target.decode(window([0xF3, 0x0F, 0xE6, 0xCA]), 0x1000)
        self.assertEqual(row.op, "cvtdq2pd")
        machine.step(row)
        self.assertEqual(machine.xmm[1], _doubles([-3.0, 7.0]))

    def test_bare_form_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0xE6, 0xCA]), 0x1000)

if __name__ == "__main__":
    unittest.main()
