import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import consensus_signer_front_115 as target  # noqa: E402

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


def _floats(values):
    return sum(_struct.unpack("<I", _struct.pack("<f", value))[0]
               << (32 * index) for index, value in enumerate(values))


class HaddSubPsTests(unittest.TestCase):
    def test_haddps_pairs(self):
        machine = make()
        machine.xmm[1] = _floats([1.0, 2.0, 3.0, 4.0])
        machine.xmm[2] = _floats([10.0, 20.0, 30.0, 40.0])
        row = target.decode(window([0xF2, 0x0F, 0x7C, 0xCA]), 0x1000)
        self.assertEqual(row.op, "haddps")
        machine.step(row)
        self.assertEqual(machine.xmm[1], _floats([3.0, 7.0, 30.0, 70.0]))

    def test_hsubps_pairs(self):
        machine = make()
        machine.xmm[1] = _floats([5.0, 1.0, 9.0, 2.0])
        machine.xmm[2] = _floats([10.0, 3.0, 8.0, 4.0])
        machine.step(target.decode(
            window([0xF2, 0x0F, 0x7D, 0xCA]), 0x1000))
        self.assertEqual(machine.xmm[1], _floats([4.0, 7.0, 7.0, 4.0]))

    def test_bare_form_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0x7C, 0xCA]), 0x1000)

if __name__ == "__main__":
    unittest.main()
