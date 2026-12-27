import math, pathlib, struct, sys, unittest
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
    machine.kregs = [0] * 8
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    machine.df = False
    return machine

def lanes(value, size):
    return [(value >> shift) & ((1 << (8 * size)) - 1)
            for shift in range(0, 128, 8 * size)]

def pack(values, size):
    return sum((value & ((1 << (8 * size)) - 1)) << (8 * size * index)
               for index, value in enumerate(values))

def evex(map_, w, vvvv, opcode, modrm, imm=None, aaa=0, z=0, b=0):
    raw = [0x62, 0xF0 | map_, (w << 7) | ((~vvvv & 15) << 3) | 0x05,
           (z << 7) | (b << 4) | 0x08 | aaa, opcode, modrm]
    if imm is not None:
        raw.append(imm)
    return raw

class Mem:
    def __init__(self, store=None):
        self.store = dict(store) if store else dict()
    def write(self, addr, count, value):
        self.store[addr] = value & ((1 << (8 * count)) - 1)
    def read(self, addr, count):
        return self.store.get(addr, 0) & ((1 << (8 * count)) - 1)
    def bytes_at(self, addr, count):
        return self.read(addr, count).to_bytes(count, "little")

class KmaskTests(unittest.TestCase):
    def test_kmov_gpr_and_register(self):
        machine = make()
        machine.regs[0] = 0x12345678
        row = target.decode(window([0xC5, 0x80, 0x92, 0xC8]), 0x1000)
        self.assertEqual(row.op, "kmovw")
        machine.step(row)
        self.assertEqual(machine.kregs[1], 0x5678)
        machine.step(target.decode(window([0xC5, 0x80, 0x90, 0xCA]), 0x1000))
        self.assertEqual(machine.kregs[1], 0x5678)
        machine.regs[0] = 0
        machine.step(target.decode(window([0xC5, 0x80, 0x93, 0xC8]), 0x1000))
        self.assertEqual(machine.regs[0], 0x5678)
    def test_three_operand_logic_and_add_wrap(self):
        machine = make()
        machine.kregs[2] = 0xFF0F
        machine.kregs[3] = 0x0FF1
        row = target.decode(window([0xC5, 0xEC, 0x41, 0xCB]), 0x1000)
        self.assertEqual(row.op, "kandw")
        machine.step(row)
        self.assertEqual(machine.kregs[1], 0x0F01)
        machine.step(target.decode(window([0xC5, 0xEC, 0x45, 0xCB]), 0x1000))
        self.assertEqual(machine.kregs[1], 0xFFFF)
        machine.step(target.decode(window([0xC5, 0xEC, 0x47, 0xCB]), 0x1000))
        self.assertEqual(machine.kregs[1], 0xF0FE)
        machine.kregs[2] = 0xFFFF
        machine.kregs[3] = 2
        machine.step(target.decode(window([0xC5, 0xEC, 0x4A, 0xCB]), 0x1000))
        self.assertEqual(machine.kregs[1], 1)
    def test_knot_and_tests(self):
        machine = make()
        machine.kregs[2] = 0x0F0F
        machine.step(target.decode(window([0xC5, 0x80, 0x44, 0xCA]), 0x1000))
        self.assertEqual(machine.kregs[1], 0xF0F0)
        machine.kregs[1] = 0xFF00
        machine.kregs[2] = 0x00FF
        machine.of = True
        machine.step(target.decode(window([0xC5, 0x80, 0x98, 0xCA]), 0x1000))
        self.assertTrue(machine.cf)
        self.assertFalse(machine.zf)
        self.assertFalse(machine.of)
        machine.step(target.decode(window([0xC5, 0x80, 0x99, 0xCA]), 0x1000))
        self.assertTrue(machine.zf)
        self.assertFalse(machine.cf)
        machine.kregs[2] = 0x0F00
        machine.step(target.decode(window([0xC5, 0x80, 0x99, 0xCA]), 0x1000))
        self.assertFalse(machine.zf)
        self.assertTrue(machine.cf)
    def test_byte_dword_qword_widths_and_memory(self):
        machine = make()
        machine.kregs[2] = 0x1FF
        row = target.decode(window([0xC5, 0x81, 0x90, 0xCA]), 0x1000)
        self.assertEqual(row.op, "kmovb")
        machine.step(row)
        self.assertEqual(machine.kregs[1], 0xFF)
        machine.kregs[2] = 0x123456789
        row = target.decode(window([0xC4, 0xE1, 0xF9, 0x90, 0xCA]), 0x1000)
        self.assertEqual(row.op, "kmovd")
        machine.step(row)
        self.assertEqual(machine.kregs[1], 0x23456789)
        machine.regs[0] = 0xFEDCBA9876543210
        row = target.decode(window([0xC4, 0xE1, 0xFB, 0x92, 0xC8]), 0x1000)
        self.assertEqual(row.op, "kmovq")
        machine.step(row)
        self.assertEqual(machine.kregs[1], 0xFEDCBA9876543210)
        machine.memory = Mem({0x3000: 0xBEEF})
        machine.regs[0] = 0x3000
        machine.step(target.decode(window([0xC5, 0x80, 0x90, 0x08]), 0x1000))
        self.assertEqual(machine.kregs[1], 0xBEEF)
        machine.regs[0] = 0x4000
        machine.step(target.decode(window([0xC5, 0x80, 0x91, 0x08]), 0x1000))
        self.assertEqual(machine.memory.store[0x4000], 0xBEEF)

if __name__ == "__main__":
    unittest.main()
