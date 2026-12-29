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


def run(mod, raw, xmm, regs=None, mem=None, k=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.k = [0xFFFF] * 8
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = True
    machine.pf = machine.af = True
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (k or {}).items():
        machine.k[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# vcomiss xmm1, xmm2 (EVEX): EFLAGS from low float32 lanes, no xmm write.
# There is no writemask form: aaa!=0 is native #UD.
BASE = [0x62, 0xF1, 0x7C, 0x08, 0x2F, 0xCA]
HIGH = [0x62, 0x51, 0x7C, 0x08, 0x2F, 0xD3]  # xmm10, xmm11
MEM = [0x62, 0xF1, 0x7C, 0x08, 0x2F, 0x08]  # xmm1, [rax]
MEM4 = [0x62, 0xF1, 0x7C, 0x08, 0x2F, 0x48, 0x01]  # [rax+4] disp8=1 x4
MEMNEG = [0x62, 0xF1, 0x7C, 0x08, 0x2F, 0x48, 0xFF]  # [rax-4]
SIB = [0x62, 0xB1, 0x7C, 0x08, 0x2F, 0x1C, 0x01]  # xmm3, [rcx+r8]


def bits(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def flags(m):
    return (m.zf, m.pf, m.cf, m.of, m.sf, m.af)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, BASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vcomiss", ("x", 1), ("x", 2), None, 6, 4))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b), (("x", 10), ("x", 11)))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b),
                                 (("x", 1), ("m", 0, None, 1, 0, False)))
                row = dec(mod, MEM4)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 4, False), 7))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.b, ("m", 0, None, 1, -4, False))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.b),
                                 (("x", 3), ("m", 1, 8, 1, 0, False)))
                for raw in ([0x62, 0xF1, 0x7C, 0x09, 0x2F, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x0A, 0x2F, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x0F, 0x2F, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x88, 0x2F, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x00, 0x2F, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x28, 0x2F, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x48, 0x2F, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x68, 0x2F, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x18, 0x2F, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x18, 0x2F, 0x08],
                            [0x62, 0xF1, 0xFC, 0x08, 0x2F, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x08, 0x2F, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x08, 0x2F, 0xCA],
                            [0x62, 0xF1, 0x7F, 0x08, 0x2F, 0xCA],
                            [0x62, 0xF1, 0x78, 0x08, 0x2F, 0xCA],
                            [0x62, 0xF1, 0x74, 0x08, 0x2F, 0xCA],
                            [0x62, 0xF1, 0x04, 0x08, 0x2F, 0xCA],
                            [0x62, 0xF2, 0x7C, 0x08, 0x2F, 0xCA],
                            [0x62, 0xF3, 0x7C, 0x08, 0x2F, 0xCA],
                            [0x62, 0xF0, 0x7C, 0x08, 0x2F, 0xCA],
                            [0x62, 0xE1, 0x7C, 0x08, 0x2F, 0xCA],
                            [0x62, 0xB1, 0x7C, 0x08, 0x2F, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x08, 0x2E, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x08, 0x58, 0xCA],
                            [0x66, 0x62, 0xF1, 0x7C, 0x08, 0x2F, 0xCA],
                            [0x48, 0x62, 0xF1, 0x7C, 0x08, 0x2F, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors, flags preset all-set in Fake via run() defaults
        # overridden below by preset: (zf, pf, cf, of, sf, af).
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for x, y, want in ((bits(3.0), bits(10.0),
                                    (False, False, True, False, False, False)),
                                   (bits(10.0), bits(3.0),
                                    (False, False, False, False, False, False)),
                                   (bits(5.0), bits(5.0),
                                    (True, False, False, False, False, False)),
                                   (0x7FC00001, bits(1.0),
                                    (True, True, True, False, False, False)),
                                   (bits(1.0), 0x7F800001,
                                    (True, True, True, False, False, False)),
                                   (0x80000000, 0,
                                    (True, False, False, False, False, False)),
                                   (0x7F800000, 0x7F7FFFFF,
                                    (False, False, False, False, False, False)),
                                   (0x00000001, 0,
                                    (False, False, False, False, False, False)),
                                   (0, 0x00000001,
                                    (False, False, True, False, False, False))):
                    m = run(mod, BASE, {1: x, 2: y})
                    m2 = m
                    self.assertEqual(flags(m2), want, (hex(x), hex(y)))
                    self.assertEqual(m.xmm[1], x)  # no xmm write
                    self.assertEqual(m.xmm[2], y)
                m = run(mod, HIGH, {10: bits(3.0), 11: bits(10.0)})
                self.assertEqual(flags(m), (False, False, True, False, False, False))
                m = run(mod, MEM, {1: bits(3.0)}, {0: 0x1000}, {0x1000: bits(10.0)})
                self.assertEqual(flags(m), (False, False, True, False, False, False))
                m = run(mod, MEM4, {1: bits(10.0)}, {0: 0x1000}, {0x1004: bits(3.0)})
                self.assertEqual(flags(m), (False, False, False, False, False, False))
                m = run(mod, MEMNEG, {1: bits(5.0)}, {0: 0x1000}, {0x0FFC: bits(5.0)})
                self.assertEqual(flags(m), (True, False, False, False, False, False))
                m = run(mod, SIB, {3: bits(3.0)}, {1: 0x1000, 8: 0x10},
                        {0x1010: bits(10.0)})
                self.assertEqual(flags(m), (False, False, True, False, False, False))


if __name__ == "__main__":
    unittest.main()
