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
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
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


# vmulss xmm1{k2}, xmm2, xmm3 (merging / zeroing): dest low = xmm2 low * xmm3 low, upper from xmm2
def base(z=0):
    return [0x62, 0xF1, 0x6E, 0x8A if z else 0x0A, 0x59, 0xCB]


HIGH = [0x62, 0x51, 0x2E, 0x0F, 0x59, 0xCB]  # xmm9{k7}, xmm10, xmm11
HIGH_Z = [0x62, 0x51, 0x2E, 0x8F, 0x59, 0xCB]
MEM = [0x62, 0xF1, 0x6E, 0x0A, 0x59, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM4 = [0x62, 0xF1, 0x6E, 0x0A, 0x59, 0x48, 0x01]  # [rax+4], disp8=1 scaled by 4
MEMNEG = [0x62, 0xF1, 0x6E, 0x0A, 0x59, 0x48, 0xFF]  # [rax-4]
SIB = [0x62, 0xB1, 0x6E, 0x0B, 0x59, 0x0C, 0x01]  # xmm1{k3}, xmm2, [rcx+r8]
ALIAS1 = [0x62, 0xF1, 0x76, 0x0A, 0x59, 0xCB]  # xmm1{k2}, xmm1, xmm3
ALIAS2 = [0x62, 0xF1, 0x6E, 0x0A, 0x59, 0xC9]  # xmm1{k2}, xmm2, xmm1
LL01 = [0x62, 0xF1, 0x6E, 0x2A, 0x59, 0xCB]  # LIG L'L=01, native same
LL10 = [0x62, 0xF1, 0x6E, 0x4A, 0x59, 0xCB]  # LIG L'L=10, native same
BREG = [0x62, 0xF1, 0x6E, 0x1A, 0x59, 0xCB]  # EVEX.b register, native same
W1 = [0x62, 0xF1, 0xEE, 0x0A, 0x59, 0xCB]  # EVEX.W=1 with pp=F3, native #UD


def scalar(value, upper):
    bits = struct.unpack("<I", struct.pack("<f", value))[0]
    return upper | bits


UPPER = 0x1122334455667788DEADBEEF00000000


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vmulss", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 4))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 | 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10 | 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 | 2 << 12))
                row = dec(mod, MEM4)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 4, False), 7))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.b, ("m", 0, None, 1, -4, False))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, 8, 1, 0, False), 2 | 3 << 12))
                for raw in (LL01, LL10, BREG):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     ("vmulss", ("x", 1), ("x", 3), 2 | 2 << 12))
                for raw in (W1,
                            [0x62, 0xF1, 0x6E, 0x08, 0x59, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x88, 0x59, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x6A, 0x59, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x1A, 0x59, 0x08],
                            [0x62, 0xF1, 0x6E, 0x02, 0x59, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0A, 0x59, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0x59, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x0A, 0x59, 0xCB],
                            [0x62, 0xF1, 0x6A, 0x0A, 0x59, 0xCB],
                            [0x62, 0xF0, 0x6E, 0x0A, 0x59, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0A, 0x59, 0xCB],
                            [0x62, 0xF3, 0x6E, 0x0A, 0x59, 0xCB],
                            [0x62, 0xF5, 0x6E, 0x0A, 0x59, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0A, 0x58, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0A, 0x5C, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xE1, 0x6E, 0x0A, 0x59, 0xCB],
                            [0x62, 0xB1, 0x6E, 0x0A, 0x59, 0xCB],
                            [0x66, 0x62, 0xF1, 0x6E, 0x0A, 0x59, 0xCB],
                            [0x48, 0x62, 0xF1, 0x6E, 0x0A, 0x59, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors, exact float32 values,
        # distinctive upper bits: dest low 2.0,
        # first source low 3.0 with its own
        # upper pattern, second source low
        # 10.0, so mask bit 0 set gives
        # 3*10 = 30.0; bit 0 clear keeps 2.0
        # merging or 0.0 zeroing; bits 127:32
        # always copied from the first source.
        # Second set first source 4.0, second
        # source 0.5 gives 2.0 when set.
        dest = scalar(2.0, UPPER)
        src1 = scalar(3.0, 0xBBBBBBBBBBBBBBBBAAAAAAAA00000000)
        addend = scalar(10.0, 0xDDDDDDDDDDDDDDDDCCCCCCCC00000000)
        upper_src = 0xBBBBBBBBBBBBBBBBAAAAAAAA00000000
        fused = scalar(30.0, upper_src)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 1, 2, 3, 0xFE, 0xFF):
                    for z in (0, 1):
                        m = run(mod, base(z=z),
                                {1: dest, 2: src1, 3: addend}, k={2: mask})
                        want = fused if mask & 1 else scalar(0.0 if z else 2.0, upper_src)
                        self.assertEqual(m.xmm[1], want, (mask, z))
                for raw in (LL01, LL10, BREG):
                    m = run(mod, raw, {1: dest, 2: src1, 3: addend}, k={2: 1})
                    self.assertEqual(m.xmm[1], fused)
                m = run(mod, base(), {1: scalar(1.5, UPPER),
                                      2: scalar(4.0, 0),
                                      3: scalar(0.5, 0)}, k={2: 1})
                self.assertEqual(m.xmm[1], scalar(2.0, 0))
                m = run(mod, HIGH, {9: dest, 10: src1, 11: addend}, k={7: 1})
                self.assertEqual(m.xmm[9], fused)
                m = run(mod, HIGH_Z, {9: dest, 10: src1, 11: addend}, k={7: 0})
                self.assertEqual(m.xmm[9], scalar(0.0, upper_src))
                m = run(mod, MEM, {1: dest, 2: src1},
                        {0: 0x1000}, {0x1000: scalar(10.0, 0)}, k={2: 1})
                self.assertEqual(m.xmm[1], scalar(30.0, upper_src))
                m = run(mod, MEM4, {1: dest, 2: src1},
                        {0: 0x1000}, {0x1004: scalar(10.0, 0)}, k={2: 1})
                self.assertEqual(m.xmm[1], scalar(30.0, upper_src))
                m = run(mod, MEMNEG, {1: dest, 2: src1},
                        {0: 0x1000}, {0x0FFC: scalar(10.0, 0)}, k={2: 1})
                self.assertEqual(m.xmm[1], scalar(30.0, upper_src))
                m = run(mod, SIB, {1: dest, 2: src1},
                        {1: 0x1000, 8: 0x10},
                        {0x1010: scalar(10.0, 0)}, k={3: 1})
                self.assertEqual(m.xmm[1], fused)
                m = run(mod, ALIAS1, {1: dest, 3: addend}, k={2: 1})
                self.assertEqual(m.xmm[1], scalar(20.0, UPPER))
                m = run(mod, ALIAS2, {1: dest, 2: src1}, k={2: 1})
                self.assertEqual(m.xmm[1], scalar(6.0, upper_src))


if __name__ == "__main__":
    unittest.main()
