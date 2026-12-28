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

# vpmovsxbq xmm1{k2}, xmm2 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF2, 0x7D, 0x8A if z else 0x0A, 0x22, 0xCA]


HIGH = [0x62, 0x52, 0x7D, 0x0F, 0x22, 0xCA]  # xmm9{k7}, xmm10
MEM = [0x62, 0xF2, 0x7D, 0x0A, 0x22, 0x08]  # xmm1{k2}, [rax]
MEM_Z = [0x62, 0xF2, 0x7D, 0x8A, 0x22, 0x08]
MEM2 = [0x62, 0xF2, 0x7D, 0x0A, 0x22, 0x48, 0x01]  # [rax+2]
MEMNEG = [0x62, 0xF2, 0x7D, 0x0A, 0x22, 0x48, 0xFF]  # [rax-2]
SIB = [0x62, 0xB2, 0x7D, 0x0B, 0x22, 0x0C, 0x01]  # xmm1{k3}, [rcx+r8]
ALIAS = [0x62, 0xF2, 0x7D, 0x0A, 0x22, 0xD2]  # xmm2{k2}, xmm2
ALIAS_Z = [0x62, 0xF2, 0x7D, 0x8A, 0x22, 0xD2]
OLD = [0x1111111111111111, 0x2222222222222222]
SRCB = [0x7F, 0x80, 0x00, 0xFF, 0x01, 0xFE, 0x40, 0xC0]


def pack_qwords(values):
    result = 0
    for lane, value in enumerate(values):
        result |= (value & 0xFFFFFFFFFFFFFFFF) << (64 * lane)
    return result


def pack_bytes(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (8 * lane)
    return result


SRC = pack_bytes(SRCB + [9] * 8)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpmovsxbq", ("x", 1), ("x", 2), 2 << 12, 6, 2))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 10), 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 << 12))
                row = dec(mod, MEM_Z)
                self.assertEqual(row.cc, 2 << 12 | 1 << 15)
                row = dec(mod, MEM2)
                self.assertEqual((row.b, row.size),
                                 (("m", 0, None, 1, 2, False), 7))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.b, ("m", 0, None, 1, -2, False))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 3 << 12))
                # unmasked, z without mask, EVEX.b
                # register/memory, L'L, V'=0, vvvv, W=1,
                # pp none/F3/F2, m-mmmm 00/0F/0F3A,
                # opcode 30/31/32/20/21/23/24/25, ppF3W1, dest/src
                # xmm17/18, reserved P0, legacy/REX
                for raw in ([0x62, 0xF2, 0x7D, 0x08, 0x22, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x88, 0x22, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x1A, 0x22, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x1A, 0x22, 0x08],
                            [0x62, 0xF2, 0x7D, 0x2A, 0x22, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x4A, 0x22, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x6A, 0x22, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x02, 0x22, 0xCA],
                            [0x62, 0xF2, 0x75, 0x0A, 0x22, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x22, 0xCA],
                            [0x62, 0xF2, 0x7C, 0x0A, 0x22, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x22, 0xCA],
                            [0x62, 0xF2, 0x7F, 0x0A, 0x22, 0xCA],
                            [0x62, 0xF0, 0x7D, 0x0A, 0x22, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x22, 0xCA],
                            [0x62, 0xF3, 0x7D, 0x0A, 0x22, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x30, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x31, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x32, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x23, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x24, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x25, 0xCA],
                            [0x62, 0xF2, 0xFE, 0x0A, 0x22, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x20, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x21, 0xCA],
                            [0x62, 0xE2, 0x7D, 0x0A, 0x22, 0xCA],
                            [0x62, 0xB2, 0x7D, 0x0A, 0x22, 0xCA],
                            [0x62, 0xF6, 0x7D, 0x0A, 0x22, 0xCA],
                            [0x66, 0x62, 0xF2, 0x7D, 0x0A, 0x22, 0xCA],
                            [0x48, 0x62, 0xF2, 0x7D, 0x0A, 0x22, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: low source bytes
        # 0x7f/0x80 sign-extend to qwords
        # 0x7f/0xffffffffffffff80. Writemask is per qword
        # lane (2 lanes); clear lanes keep
        # the old destination qword merging
        # or zero zeroing.
        old = pack_qwords(OLD)
        full = [0x7F, 0xFFFFFFFFFFFFFF80]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(), 0x3, full),
                        (base(z=1), 0x3, full),
                        (base(), 0, OLD),
                        (base(z=1), 0, [0, 0]),
                        (base(), 0x1, [0x7F, OLD[1]]),
                        (base(z=1), 0x1, [0x7F, 0]),
                        (base(), 0x2, [OLD[0], 0xFFFFFFFFFFFFFF80]),
                        (base(z=1), 0x2, [0, 0xFFFFFFFFFFFFFF80]),
                        # mask bits above lane 1 ignored
                        (base(), 0x4, OLD),
                        (base(z=1), 0x4, [0, 0]),
                        (base(), 0x7, full),
                        (base(), 0xFFFF, full)):
                    m = run(mod, raw, {1: old, 2: SRC}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack_qwords(want), (raw, mask))
                    self.assertEqual(m.xmm[2], SRC)
                m = run(mod, HIGH, {9: old, 10: SRC}, k={7: 0x1})
                self.assertEqual(m.xmm[9], pack_qwords([0x7F, OLD[1]]))
                # memory source (merging and zeroing);
                # memory itself is unchanged
                for raw, mask, want in (
                        (MEM, 0x1, [0x7F, OLD[1]]),
                        (MEM_Z, 0x2, [0, 0xFFFFFFFFFFFFFF80]),
                        (MEM, 0x3, full)):
                    m = run(mod, raw, {1: old}, {0: 0x1000},
                            {0x1000: SRC}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack_qwords(want), (raw, mask))
                    self.assertEqual(m.memory.read(0x1000, 16), SRC)
                m = run(mod, MEM2, {1: old}, {0: 0x1000},
                        {0x1000: pack_bytes([0xAA, 0xBB] + SRCB)},
                        k={2: 0x3})
                self.assertEqual(m.xmm[1], pack_qwords(full))
                m = run(mod, SIB, {1: old}, {1: 0x1000, 8: 0x10},
                        {0x1010: SRC}, k={3: 0x3})
                self.assertEqual(m.xmm[1], pack_qwords(full))
                # alias dest = source (native)
                m = run(mod, ALIAS, {2: SRC}, k={2: 0x1})
                self.assertEqual(m.xmm[2], pack_qwords(
                    [0x7F, 0x0909090909090909]))
                m = run(mod, ALIAS, {2: SRC}, k={2: 0x3})
                self.assertEqual(m.xmm[2], pack_qwords(full))
                m = run(mod, ALIAS, {2: SRC}, k={2: 0})
                self.assertEqual(m.xmm[2], pack_qwords(
                    [0xC040FE01FF00807F, 0x0909090909090909]))
                m = run(mod, ALIAS_Z, {2: SRC}, k={2: 0x1})
                self.assertEqual(m.xmm[2], pack_qwords([0x7F, 0]))


if __name__ == "__main__":
    unittest.main()
