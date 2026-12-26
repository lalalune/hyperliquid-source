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


# vpalignr xmm0, xmm1, xmm2, imm8; encodings verified with
# as/objdump (c4 e3 71 0f c2 05; c4 e3 71 0f 00 10 memory;
# c4 43 31 0f c2 ff xmm8, xmm9, xmm10, 255)
def raw(imm):
    return [0xC4, 0xE3, 0x71, 0x0F, 0xC2, imm]


def val(first):
    return int.from_bytes(bytes(range(first, first + 16)), "little")


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, raw(5))
                self.assertEqual(row.op, "vpalignr")
                self.assertEqual(row.a, ("x", 0))
                self.assertEqual(row.b, ("x", 2))
                self.assertEqual(row.cc, 1)
                self.assertEqual(row.width, 16)
                self.assertEqual(row.target, 5)
                row = dec(mod, [0xC4, 0x43, 0x31, 0x0F, 0xC2, 0xFF])
                self.assertEqual((row.a, row.b, row.cc, row.target),
                                 (("x", 8), ("x", 10), 9, 255))
                row = dec(mod, [0xC4, 0xE3, 0x71, 0x0F, 0x00, 0x10])
                self.assertEqual(row.op, "vpalignr")
                self.assertNotEqual(row.b[0], "x")
                self.assertEqual((row.cc, row.target), (1, 16))

    def test_execute(self):
        # src2 bytes 0..15 (low), src1 bytes 16..31 (high)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                cases = {0: bytes(range(0, 16)),
                         5: bytes(range(5, 21)),
                         16: bytes(range(16, 32)),
                         20: bytes(range(20, 32)) + bytes(4),
                         31: bytes([31]) + bytes(15),
                         32: bytes(16), 255: bytes(16)}
                for imm, want in cases.items():
                    m = run(mod, raw(imm),
                            {0: (1 << 128) - 1, 1: val(16), 2: val(0)})
                    self.assertEqual(m.xmm[0],
                                     int.from_bytes(want, "little"), imm)
                # memory second source, imm8 = 16 gives src1
                machine = mod.Machine.__new__(mod.Machine)
                machine.regs = [0] * 16
                machine.xmm = [(1 << 128) - 1] * 16
                machine.memory = FakeMemory()
                machine.intercepts = {}
                machine.cf = machine.zf = machine.sf = machine.of = False
                machine.pf = machine.af = False
                machine.xmm[1] = val(16)
                machine.memory.write(0, 16, val(0))
                machine.step(dec(mod, [0xC4, 0xE3, 0x71, 0x0F, 0x00, 5]))
                self.assertEqual(machine.xmm[0],
                                 int.from_bytes(bytes(range(5, 21)),
                                                "little"))
                # extended registers
                m = run(mod, [0xC4, 0x43, 0x31, 0x0F, 0xC2, 1],
                        {8: (1 << 128) - 1, 9: val(16), 10: val(0)})
                self.assertEqual(m.xmm[8],
                                 int.from_bytes(bytes(range(1, 17)),
                                                "little"))

if __name__ == "__main__":
    unittest.main()
