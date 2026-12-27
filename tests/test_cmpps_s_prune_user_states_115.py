import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import prune_user_states_115 as target  # noqa: E402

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


class CmppsTests(unittest.TestCase):
    def test_cmpps_eq_lanes(self):
        machine = make()
        machine.xmm[1] = _singles([1.0, 2.0, 3.0, 4.0])
        machine.xmm[2] = _singles([1.0, 9.0, 3.0, 0.0])
        row = target.decode(
            window([0x0F, 0xC2, 0xCA, 0x00]), 0x1000)
        self.assertEqual(row.op, "cmpps")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [0xFFFFFFFF, 0, 0xFFFFFFFF, 0])

    def test_cmpps_lt_and_unordered(self):
        machine = make()
        machine.xmm[1] = _singles([1.0, float("nan"), 3.0, 4.0])
        machine.xmm[2] = _singles([2.0, 1.0, 3.0, 9.0])
        machine.step(target.decode(
            window([0x0F, 0xC2, 0xCA, 0x01]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [0xFFFFFFFF, 0, 0, 0xFFFFFFFF])
        machine.xmm[1] = _singles([1.0, float("nan"), 3.0, 4.0])
        machine.step(target.decode(
            window([0x0F, 0xC2, 0xCA, 0x03]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [0, 0xFFFFFFFF, 0, 0])

    def test_cmpss_preserves_upper(self):
        machine = make()
        machine.xmm[1] = (0xAABB << 64) | _singles([2.0, 7.0])
        machine.xmm[2] = _singles([2.0, 1.0])
        row = target.decode(
            window([0xF3, 0x0F, 0xC2, 0xCA, 0x00]), 0x1000)
        self.assertEqual(row.op, "cmpss")
        machine.step(row)
        self.assertEqual(machine.xmm[1],
                         (0xAABB << 64) | _singles([7.0]) << 32
                         | 0xFFFFFFFF)

    def test_cmpsd_preserves_upper(self):
        machine = make()
        machine.xmm[1] = (0xAABB << 64) | _struct.unpack(
            "<Q", _struct.pack("<d", 5.0))[0]
        machine.xmm[2] = _struct.unpack(
            "<Q", _struct.pack("<d", 9.0))[0]
        row = target.decode(
            window([0xF2, 0x0F, 0xC2, 0xCA, 0x02]), 0x1000)
        self.assertEqual(row.op, "cmpsd")
        machine.step(row)
        self.assertEqual(machine.xmm[1],
                         (0xAABB << 64) | 0xFFFFFFFFFFFFFFFF)

if __name__ == "__main__":
    unittest.main()
