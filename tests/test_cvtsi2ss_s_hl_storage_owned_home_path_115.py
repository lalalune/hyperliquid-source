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


def _single(value):
    return _struct.unpack("<I", _struct.pack("<f", value))[0]


class Cvtsi2ssTests(unittest.TestCase):
    def test_cvtsi2ss_from_register(self):
        machine = make()
        machine.xmm[1] = 0xAABB << 64 | 7 << 32
        machine.regs[2] = 0xFFFFFFFD
        row = target.decode(window([0xF3, 0x0F, 0x2A, 0xCA]), 0x1000)
        self.assertEqual(row.op, "cvtsi2ss")
        machine.step(row)
        self.assertEqual(machine.xmm[1],
                         (0xAABB << 64) | 7 << 32 | _single(-3.0))

    def test_cvtsi2ss_rex_wide(self):
        machine = make()
        machine.regs[2] = (1 << 64) - 5
        row = target.decode(
            window([0xF3, 0x48, 0x0F, 0x2A, 0xCA]), 0x1000)
        self.assertEqual(row.op, "cvtsi2ss")
        machine.step(row)
        self.assertEqual(machine.xmm[1] & 0xFFFFFFFF, _single(-5.0))

if __name__ == "__main__":
    unittest.main()
