import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import node_runtime_clap_arg_display_115 as target  # noqa: E402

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


def _double(value):
    return _struct.unpack("<Q", _struct.pack("<d", value))[0]


class Cvt2siTests(unittest.TestCase):
    def test_cvtss2si_rounds_to_even(self):
        machine = make()
        machine.xmm[2] = _single(2.5)
        row = target.decode(window([0xF3, 0x0F, 0x2D, 0xCA]), 0x1000)
        self.assertEqual(row.op, "cvtss2si")
        machine.step(row)
        self.assertEqual(machine.regs[1], 2)
        machine.xmm[2] = _single(3.5)
        machine.step(target.decode(
            window([0xF3, 0x0F, 0x2D, 0xCA]), 0x1000))
        self.assertEqual(machine.regs[1], 4)

    def test_cvtsd2si_rounds(self):
        machine = make()
        machine.xmm[2] = _double(-1.6)
        machine.step(target.decode(
            window([0xF2, 0x0F, 0x2D, 0xCA]), 0x1000))
        self.assertEqual(machine.regs[1], (-2) & 0xFFFFFFFF)

    def test_cvttss2si_truncates(self):
        machine = make()
        machine.xmm[2] = _single(-1.9)
        machine.step(target.decode(
            window([0xF3, 0x0F, 0x2C, 0xCA]), 0x1000))
        self.assertEqual(machine.regs[1], (-1) & 0xFFFFFFFF)

    def test_bare_form_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0x2D, 0xCA]), 0x1000)

if __name__ == "__main__":
    unittest.main()
