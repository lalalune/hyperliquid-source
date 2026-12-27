import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re004_action_dispatch_115 as target  # noqa: E402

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


class AddpsTests(unittest.TestCase):
    def test_addps_lanes(self):
        machine = make()
        machine.xmm[1] = _singles([1.0, 2.0, -3.0, 0.5])
        machine.xmm[2] = _singles([10.0, 20.0, 3.0, 0.25])
        row = target.decode(window([0x0F, 0x58, 0xCA]), 0x1000)
        self.assertEqual(row.op, "addps")
        machine.step(row)
        self.assertEqual(machine.xmm[1],
                         _singles([11.0, 22.0, 0.0, 0.75]))

    def test_mulps_and_divps(self):
        machine = make()
        machine.xmm[1] = _singles([2.0, 3.0, 4.0, 5.0])
        machine.xmm[2] = _singles([10.0, 0.5, 0.25, 2.0])
        machine.step(target.decode(window([0x0F, 0x59, 0xCA]), 0x1000))
        self.assertEqual(machine.xmm[1],
                         _singles([20.0, 1.5, 1.0, 10.0]))
        machine.step(target.decode(window([0x0F, 0x5E, 0xCA]), 0x1000))
        self.assertEqual(machine.xmm[1],
                         _singles([2.0, 3.0, 4.0, 5.0]))

    def test_minps_maxps_second_operand_wins(self):
        machine = make()
        machine.xmm[1] = _singles([1.0, 9.0, 3.0, 3.0])
        machine.xmm[2] = _singles([9.0, 1.0, 3.0, -0.0])
        machine.step(target.decode(window([0x0F, 0x5D, 0xCA]), 0x1000))
        self.assertEqual(machine.xmm[1],
                         _singles([1.0, 1.0, 3.0, -0.0]))

if __name__ == "__main__":
    unittest.main()
