import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402

MODS = (staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115,)

class FakeMemory:
    def __init__(self):
        self.mem = {}
    def write(self, addr, count, value):
        for i in range(count):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0)
                                    for i in range(count)), "little")
    def bytes_at(self, addr, count):
        return bytes(self.mem.get(addr + i, 0) for i in range(count))


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, xmm, regs=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    machine.step(dec(mod, raw))
    return machine


# vpperm/vpcmov xmm0, xmm1, xmm2, xmm3 (gcc -mxop + objdump
# verified: 8f e8 70 a3 c2 30 / 8f e8 70 a2 c2 30)
CASES = {'vpperm': [0x8F, 0xE8, 0x70, 0xA3, 0xC2, 0x30],
         'vpcmov': [0x8F, 0xE8, 0x70, 0xA2, 0xC2, 0x30]}


def pack8(values):
    return sum((v & 0xFF) << (8 * i) for i, v in enumerate(values))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 0))
                    self.assertEqual(row.b, ("x", 2))
                    self.assertEqual(row.cc, 1)
                    self.assertEqual(row.target, 0x30)
                    # extended: xmm8, xmm9, xmm10, xmm11
                    # (8f 48 30 a2/a3 c2 b0, assembler verified)
                    row = dec(mod, [0x8F, 0x48, 0x30, raw[3], 0xC2, 0xB0])
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 8))
                    self.assertEqual(row.b, ("x", 10))
                    self.assertEqual(row.cc, 9)
                    self.assertEqual(row.target, 0xB0)
                    # memory src2: vpperm xmm0, xmm1, [rax], xmm3
                    row = dec(mod, [0x8F, 0xE8, 0x70, 0xA3, 0x00, 0x30])
                    self.assertEqual(row.op, "vpperm")
                    self.assertNotEqual(row.b[0], "x")
                    self.assertEqual(row.target, 0x30)

    def test_execute(self):
        full = (1 << 128) - 1
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # vpperm: selector bytes cover all eight control
                # values plus src2 selection (bit 4)
                first = pack8([0x81, 0x7F] + [0x80 + i for i in range(2, 16)])
                second = pack8(list(range(16)))
                selector = pack8([0x00, 0x21, 0x41, 0x61, 0x80, 0xA0,
                                  0xC0, 0xE1, 0xD0, 0x1F, 0x0F, 11, 12,
                                  13, 14, 15])
                m = run(mod, CASES["vpperm"],
                        {0: full, 1: first, 2: second, 3: selector})
                self.assertEqual(m.xmm[0], pack8(
                    [0x81, 0x80, 0xFE, 0x01, 0x00, 0xFF, 0xFF, 0xFF,
                     0x00, 0x0F, 0x8F, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F]))
                # vpcmov: selector bits pick src2, clear bits src1
                mask = int.from_bytes(bytes([0x0F, 0xF0] * 8), "little")
                m = run(mod, CASES["vpcmov"],
                        {0: 0, 1: full, 2: 0, 3: mask})
                self.assertEqual(m.xmm[0], ~mask & full)
                m = run(mod, CASES["vpcmov"],
                        {0: 0, 1: 0, 2: full, 3: mask})
                self.assertEqual(m.xmm[0], mask)
                # memory src2 with identity-from-src2 selector
                machine = mod.Machine.__new__(mod.Machine)
                machine.regs = [0] * 16
                machine.xmm = [full] * 16
                machine.memory = FakeMemory()
                machine.intercepts = {}
                machine.cf = machine.zf = machine.sf = machine.of = False
                machine.pf = machine.af = False
                machine.xmm[1] = 0
                machine.xmm[3] = pack8([16 + i for i in range(16)])
                machine.memory.write(0, 16, second)
                machine.step(dec(mod, [0x8F, 0xE8, 0x70, 0xA3,
                                       0x00, 0x30]))
                self.assertEqual(machine.xmm[0], second)

if __name__ == "__main__":
    unittest.main()
