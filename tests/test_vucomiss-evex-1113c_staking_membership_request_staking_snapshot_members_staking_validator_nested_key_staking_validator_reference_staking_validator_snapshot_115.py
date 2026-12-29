import pathlib
import struct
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


def run(mod, raw, xmm, regs=None, mem=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = True
    machine.pf = machine.af = True
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# vucomiss xmm2, xmm3 (EVEX): flags from low float32 lanes, no xmm write
BASE = [0x62, 0xF1, 0x7C, 0x08, 0x2E, 0xD3]
HIGH = [0x62, 0x51, 0x7C, 0x08, 0x2E, 0xD3]  # xmm10, xmm11
MEM = [0x62, 0xF1, 0x7C, 0x08, 0x2E, 0x10]  # xmm2, [rax]
MEM4 = [0x62, 0xF1, 0x7C, 0x08, 0x2E, 0x50, 0x01]  # [rax+4] disp8=1 x4
MEMNEG = [0x62, 0xF1, 0x7C, 0x08, 0x2E, 0x50, 0xFF]  # [rax-4]
SIB = [0x62, 0xB1, 0x7C, 0x08, 0x2E, 0x14, 0x01]  # xmm2, [rcx+r8] (X extends index)


def bits(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def flags(m):
    return (m.zf, m.pf, m.cf, m.of, m.sf, m.af)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, BASE)
                self.assertEqual((row.op, row.a, row.b, row.size, row.width),
                                 ("vucomiss", ("x", 2), ("x", 3), 6, 4))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b), (("x", 10), ("x", 11)))
                row = dec(mod, MEM)
                self.assertEqual(row.b, ("m", 0, None, 1, 0, False))
                row = dec(mod, MEM4)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 4, False), 7))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.b, ("m", 0, None, 1, -4, False))
                row = dec(mod, SIB)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # L'L 01/10 ignored natively; b with register operand executes
                for p2 in (0x28, 0x48, 0x18):
                    row = dec(mod, [0x62, 0xF1, 0x7C, p2, 0x2E, 0xD3])
                    self.assertEqual((row.a, row.b), (("x", 2), ("x", 3)))
                for raw in ([0x62, 0xF1, 0x7C, 0x09, 0x2E, 0xD3],   # aaa=k1: no mask form, #UD
                            [0x62, 0xF1, 0x7C, 0x0B, 0x2E, 0xD3],   # aaa=k3
                            [0x62, 0xF1, 0x7C, 0x0F, 0x2E, 0xD3],   # aaa=k7
                            [0x62, 0xF1, 0x7C, 0x88, 0x2E, 0xD3],   # z
                            [0x62, 0xF1, 0x7C, 0x68, 0x2E, 0xD3],   # L'L=11
                            [0x62, 0xF1, 0x7C, 0x18, 0x2E, 0x10],   # b with memory
                            [0x62, 0xF1, 0x7C, 0x00, 0x2E, 0xD3],   # V'=0
                            [0x62, 0xF1, 0x04, 0x08, 0x2E, 0xD3],   # vvvv=0000
                            [0x62, 0xF1, 0x74, 0x08, 0x2E, 0xD3],   # vvvv=1110
                            [0x62, 0xF1, 0xFC, 0x08, 0x2E, 0xD3],   # W=1
                            [0x62, 0xF1, 0x7D, 0x08, 0x2E, 0xD3],   # pp=66
                            [0x62, 0xF1, 0x7E, 0x08, 0x2E, 0xD3],   # pp=F3
                            [0x62, 0xF1, 0x7F, 0x08, 0x2E, 0xD3],   # pp=F2
                            [0x62, 0xF1, 0x78, 0x08, 0x2E, 0xD3],   # U=0
                            [0x62, 0xF2, 0x7C, 0x08, 0x2E, 0xD3],   # m-mmmm=0F38
                            [0x62, 0xF3, 0x7C, 0x08, 0x2E, 0xD3],   # m-mmmm=0F3A
                            [0x62, 0xF0, 0x7C, 0x08, 0x2E, 0xD3],   # m-mmmm=00
                            [0x62, 0xE1, 0x7C, 0x08, 0x2E, 0xD3],   # R' clear: xmm18 unmodelled
                            [0x62, 0xB1, 0x7C, 0x08, 0x2E, 0xD3],   # X clear reg: xmm19 unmodelled
                            [0x62, 0xF1, 0x7C, 0x08, 0x2F, 0xD3],   # vcomiss opcode
                            [0x66, 0x62, 0xF1, 0x7C, 0x08, 0x2E, 0xD3],
                            [0x48, 0x62, 0xF1, 0x7C, 0x08, 0x2E, 0xD3]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors, flags preset all-ones: lt CF only, gt none,
        # eq ZF only, unordered ZF=PF=CF; OF/SF/AF always cleared.
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for x, y, want in ((bits(3.0), bits(10.0), (False, False, True)),
                                   (bits(10.0), bits(3.0), (False, False, False)),
                                   (bits(5.0), bits(5.0), (True, False, False)),
                                   (0x7FC00001, bits(1.0), (True, True, True)),
                                   (0x7F800001, bits(1.0), (True, True, True)),
                                   (bits(1.0), 0xFFC00000, (True, True, True)),
                                   (0x80000000, 0, (True, False, False)),
                                   (0x7F800000, 0x7F7FFFFF, (False, False, False)),
                                   (0x00000001, 0, (False, False, False)),
                                   (0, 0x00000001, (False, False, True))):
                    m = run(mod, BASE, {2: x | (0xDEADBEEF << 32), 3: y})
                    self.assertEqual(flags(m), want + (False, False, False),
                                     (hex(x), hex(y)))
                    self.assertEqual(m.xmm[2], x | (0xDEADBEEF << 32))
                m = run(mod, HIGH, {10: bits(3.0), 11: bits(10.0)})
                self.assertEqual(flags(m), (False, False, True, False, False, False))
                m = run(mod, MEM, {2: bits(3.0)}, {0: 0x1000}, {0x1000: bits(10.0)})
                self.assertEqual(flags(m), (False, False, True, False, False, False))
                m = run(mod, MEM4, {2: bits(3.0)}, {0: 0x1000}, {0x1004: bits(10.0)})
                self.assertEqual(flags(m), (False, False, True, False, False, False))
                m = run(mod, MEMNEG, {2: bits(3.0)}, {0: 0x1000}, {0x0FFC: bits(10.0)})
                self.assertEqual(flags(m), (False, False, True, False, False, False))
                m = run(mod, SIB, {2: bits(3.0)}, {1: 0x1000, 8: 0x10},
                        {0x1010: bits(10.0)})
                self.assertEqual(flags(m), (False, False, True, False, False, False))


if __name__ == "__main__":
    unittest.main()
