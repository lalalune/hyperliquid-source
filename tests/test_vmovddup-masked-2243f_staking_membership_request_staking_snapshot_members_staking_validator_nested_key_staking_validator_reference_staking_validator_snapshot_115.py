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


def run(mod, raw, xmm, regs=None, mem=None, k=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.k = [0xFF] * 8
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


# vmovddup xmm1{k2}, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF1, 0xFF, 0x8A if z else 0x0A, 0x12, 0xCB]


HIGH = [0x62, 0x51, 0xFF, 0x0F, 0x12, 0xCB]  # xmm9{k7}, xmm11
HIGH_Z = [0x62, 0x51, 0xFF, 0x8F, 0x12, 0xCB]
MEM = [0x62, 0xF1, 0xFF, 0x0A, 0x12, 0x08]  # xmm1{k2}, [rax]
MEM8 = [0x62, 0xF1, 0xFF, 0x8A, 0x12, 0x48, 0x01]  # {z} [rax+8]
SIB = [0x62, 0xB1, 0xFF, 0x0B, 0x12, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS = [0x62, 0xF1, 0xFF, 0x0A, 0x12, 0xDB]  # xmm3{k2}, xmm3
ALIAS_Z = [0x62, 0xF1, 0xFF, 0x8A, 0x12, 0xDB]

SRC = 0x1122334455667788
OLD = 0xBBBBBBBBBBBBBBBB << 64 | 0xAAAAAAAAAAAAAAAA
SRCH = 0x9999999999999999 << 64 | SRC


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vmovddup", ("x", 1), ("x", 3), 2 << 12, 6, 8))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 << 12))
                row = dec(mod, MEM8)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 8, False), 2 << 12 | 1 << 15, 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 3 << 12))
                # unmasked, z without mask, EVEX.b
                # (register and memory), L'L, V'=0,
                # vvvv other than 1111, W/pp combos,
                # U=0, m-mmmm 00/0F38/0F3A, opcode 16,
                # dest/src xmm17/19, reserved P0 bit,
                # legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF1, 0xFF, 0x08, 0x12, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x88, 0x12, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x1A, 0x12, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x1A, 0x12, 0x08],
                            [0x62, 0xF1, 0xFF, 0x2A, 0x12, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x4A, 0x12, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x6A, 0x12, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x02, 0x12, 0xCB],
                            [0x62, 0xF1, 0xF7, 0x0A, 0x12, 0xCB],
                            [0x62, 0xF1, 0x7F, 0x0A, 0x12, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x0A, 0x12, 0xCB],
                            [0x62, 0xF1, 0xFE, 0x0A, 0x12, 0xCB],
                            [0x62, 0xF1, 0xFC, 0x0A, 0x12, 0xCB],
                            [0x62, 0xF1, 0xFB, 0x0A, 0x12, 0xCB],
                            [0x62, 0xF0, 0xFF, 0x0A, 0x12, 0xCB],
                            [0x62, 0xF2, 0xFF, 0x0A, 0x12, 0xCB],
                            [0x62, 0xF3, 0xFF, 0x0A, 0x12, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x0A, 0x16, 0xCB],
                            [0x62, 0xE1, 0xFF, 0x0A, 0x12, 0xCB],
                            [0x62, 0xB1, 0xFF, 0x0A, 0x12, 0xCB],
                            [0x62, 0xF5, 0xFF, 0x0A, 0x12, 0xCB],
                            [0x66, 0x62, 0xF1, 0xFF, 0x0A, 0x12, 0xCB],
                            [0x48, 0x62, 0xF1, 0xFF, 0x0A, 0x12, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: source low qword
        # 0x1122334455667788 (register high qword
        # 0x9999999999999999 ignored), old dest
        # lanes 0xAAAAAAAAAAAAAAAA /
        # 0xBBBBBBBBBBBBBBBB. Mask bit set takes
        # the duplicated qword, clear keeps old
        # dest merging or zero zeroing.
        dup = SRC << 64 | SRC
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(), 3, dup),
                        (base(z=1), 3, dup),
                        (base(), 0, OLD),
                        (base(z=1), 0, 0),
                        (base(), 1, 0xBBBBBBBBBBBBBBBB << 64 | SRC),
                        (base(z=1), 1, SRC),
                        (base(), 2, SRC << 64 | 0xAAAAAAAAAAAAAAAA),
                        (base(z=1), 2, SRC << 64),
                        # mask bits above lane 1 ignored
                        (base(), 4, OLD),
                        (base(z=1), 4, 0),
                        (base(), 5, 0xBBBBBBBBBBBBBBBB << 64 | SRC),
                        (base(), 0xFFFF, dup)):
                    m = run(mod, raw, {1: OLD, 3: SRCH}, k={2: mask})
                    self.assertEqual(m.xmm[1], want, (raw, mask))
                m = run(mod, HIGH, {9: OLD, 11: SRCH}, k={7: 2})
                self.assertEqual(m.xmm[9], SRC << 64 | 0xAAAAAAAAAAAAAAAA)
                m = run(mod, HIGH_Z, {9: OLD, 11: SRCH}, k={7: 2})
                self.assertEqual(m.xmm[9], SRC << 64)
                # mem64 source (native [rax]=SRC)
                m = run(mod, MEM, {1: OLD}, regs={0: 0x1000},
                        mem={0x1000: SRC}, k={2: 1})
                self.assertEqual(m.xmm[1], 0xBBBBBBBBBBBBBBBB << 64 | SRC)
                m = run(mod, MEM8, {1: OLD}, regs={0: 0x1000},
                        mem={0x1008: SRC}, k={2: 2})
                self.assertEqual(m.xmm[1], SRC << 64)
                # alias dest = source (native)
                m = run(mod, ALIAS, {3: SRCH}, k={2: 3})
                self.assertEqual(m.xmm[3], dup)
                m = run(mod, ALIAS, {3: SRCH}, k={2: 1})
                self.assertEqual(m.xmm[3], 0x9999999999999999 << 64 | SRC)
                m = run(mod, ALIAS_Z, {3: SRCH}, k={2: 1})
                self.assertEqual(m.xmm[3], SRC)


if __name__ == "__main__":
    unittest.main()
