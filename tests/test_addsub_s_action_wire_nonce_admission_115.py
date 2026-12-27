import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import action_wire_nonce_admission_115 as target  # noqa: E402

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


def _packf(values, fmt, size):
    return sum(_struct.unpack("<I" if size == 4 else "<Q",
                              _struct.pack(fmt, value))[0]
               << (8 * size * index)
               for index, value in enumerate(values))


class AddsubTests(unittest.TestCase):
    def test_addsubps_alternates(self):
        machine = make()
        machine.xmm[1] = _packf([10.0, 10.0, 10.0, 10.0], "<f", 4)
        machine.xmm[2] = _packf([1.0, 2.0, 3.0, 4.0], "<f", 4)
        row = target.decode(window([0xF2, 0x0F, 0xD0, 0xCA]), 0x1000)
        self.assertEqual(row.op, "addsubps")
        machine.step(row)
        self.assertEqual(machine.xmm[1],
                         _packf([9.0, 12.0, 7.0, 14.0], "<f", 4))

    def test_addsubpd_alternates(self):
        machine = make()
        machine.xmm[1] = _packf([10.0, 10.0], "<d", 8)
        machine.xmm[2] = _packf([1.5, 2.5], "<d", 8)
        machine.step(target.decode(
            window([0x66, 0x0F, 0xD0, 0xCA]), 0x1000))
        self.assertEqual(machine.xmm[1], _packf([8.5, 12.5], "<d", 8))

    def test_bare_form_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0xD0, 0xCA]), 0x1000)

if __name__ == "__main__":
    unittest.main()
