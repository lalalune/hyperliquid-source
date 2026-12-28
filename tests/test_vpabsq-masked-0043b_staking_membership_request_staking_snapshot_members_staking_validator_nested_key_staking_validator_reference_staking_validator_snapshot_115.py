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


# vpabsq xmm1{k2}, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF2, 0xFD, 0x8A if z else 0x0A, 0x1F, 0xCB]


HIGH = [0x62, 0x52, 0xFD, 0x0F, 0x1F, 0xCB]  # xmm9{k7}, xmm11
HIGH_Z = [0x62, 0x52, 0xFD, 0x8F, 0x1F, 0xCB]
MEM = [0x62, 0xF2, 0xFD, 0x0A, 0x1F, 0x08]  # xmm1{k2}, [rax]
MEM16 = [0x62, 0xF2, 0xFD, 0x8A, 0x1F, 0x48, 0x01]  # {z} [rax+16]
SIB = [0x62, 0xB2, 0xFD, 0x0B, 0x1F, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS = [0x62, 0xF2, 0xFD, 0x0A, 0x1F, 0xDB]  # xmm3{k2}, xmm3
ALIAS_Z = [0x62, 0xF2, 0xFD, 0x8A, 0x1F, 0xDB]

def qw(*lanes):
    return sum(v << (64 * i) for i, v in enumerate(lanes))


SRC = qw(0xFFFFFFFFFFFFFFFB, 0x8000000000000001)
OLD = qw(0xAAAAAAAAAAAAAAAA, 0xBBBBBBBBBBBBBBBB)
ABS = qw(0x0000000000000005, 0x7FFFFFFFFFFFFFFF)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpabsq", ("x", 1), ("x", 3), 2 << 12, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 << 12 | 1 << 15, 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 3 << 12))
                # unmasked, z without mask, EVEX.b
                # (register and broadcast memory),
                # L'L, V'=0, vvvv other than 1111,
                # W/pp combos, U=0, m-mmmm
                # 00/0F/0F3A, opcode 1E,
                # dest/src xmm17/19, reserved P0
                # bit, legacy prefix or REX
                for raw in ([0x62, 0xF2, 0xFD, 0x08, 0x1F, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x88, 0x1F, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x1A, 0x1F, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x1A, 0x1F, 0x08],
                            [0x62, 0xF2, 0xFD, 0x2A, 0x1F, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x4A, 0x1F, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x6A, 0x1F, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x02, 0x1F, 0xCB],
                            [0x62, 0xF2, 0xF5, 0x0A, 0x1F, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x1F, 0xCB],
                            [0x62, 0xF2, 0xFE, 0x0A, 0x1F, 0xCB],
                            [0x62, 0xF2, 0xFF, 0x0A, 0x1F, 0xCB],
                            [0x62, 0xF2, 0xFC, 0x0A, 0x1F, 0xCB],
                            [0x62, 0xF2, 0xF9, 0x0A, 0x1F, 0xCB],
                            [0x62, 0xF0, 0xFD, 0x0A, 0x1F, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x0A, 0x1F, 0xCB],
                            [0x62, 0xF3, 0xFD, 0x0A, 0x1F, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x1E, 0xCB],
                            [0x62, 0xE2, 0xFD, 0x0A, 0x1F, 0xCB],
                            [0x62, 0xB2, 0xFD, 0x0A, 0x1F, 0xCB],
                            [0x62, 0xF6, 0xFD, 0x0A, 0x1F, 0xCB],
                            [0x66, 0x62, 0xF2, 0xFD, 0x0A, 0x1F, 0xCB],
                            [0x48, 0x62, 0xF2, 0xFD, 0x0A, 0x1F, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: source quadwords
        # -5/-(2**63-1), old dest quadwords
        # 0xAAAAAAAAAAAAAAAA/
        # 0xBBBBBBBBBBBBBBBB. Mask bit set
        # takes the absolute value, clear
        # keeps old dest merging or zero
        # zeroing.
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(), 3, ABS),
                        (base(z=1), 3, ABS),
                        (base(), 0, OLD),
                        (base(z=1), 0, 0),
                        (base(), 1, qw(0x0000000000000005,
                                       0xBBBBBBBBBBBBBBBB)),
                        (base(z=1), 1, qw(0x0000000000000005, 0)),
                        (base(), 2, qw(0xAAAAAAAAAAAAAAAA,
                                       0x7FFFFFFFFFFFFFFF)),
                        (base(z=1), 2, qw(0, 0x7FFFFFFFFFFFFFFF)),
                        # mask bits above lane 1 ignored
                        (base(), 4, OLD),
                        (base(z=1), 4, 0),
                        (base(), 7, ABS),
                        (base(), 0xFFFF, ABS)):
                    m = run(mod, raw, {1: OLD, 3: SRC}, k={2: mask})
                    self.assertEqual(m.xmm[1], want, (raw, mask))
                # -2**63 maps to 0x8000000000000000
                m = run(mod, base(), {1: OLD, 3: qw(0x8000000000000000, 7)},
                        k={2: 3})
                self.assertEqual(m.xmm[1], qw(0x8000000000000000, 7))
                m = run(mod, HIGH, {9: OLD, 11: SRC}, k={7: 2})
                self.assertEqual(m.xmm[9], qw(0xAAAAAAAAAAAAAAAA,
                                              0x7FFFFFFFFFFFFFFF))
                m = run(mod, HIGH_Z, {9: OLD, 11: SRC}, k={7: 2})
                self.assertEqual(m.xmm[9], qw(0, 0x7FFFFFFFFFFFFFFF))
                # mem128 source (native [rax]=SRC)
                m = run(mod, MEM, {1: OLD}, regs={0: 0x1000},
                        mem={0x1000: SRC}, k={2: 2})
                self.assertEqual(m.xmm[1], qw(0xAAAAAAAAAAAAAAAA,
                                              0x7FFFFFFFFFFFFFFF))
                m = run(mod, MEM16, {1: OLD}, regs={0: 0x1000},
                        mem={0x1010: SRC}, k={2: 1})
                self.assertEqual(m.xmm[1], qw(0x0000000000000005, 0))
                # alias dest = source
                m = run(mod, ALIAS, {3: SRC}, k={2: 3})
                self.assertEqual(m.xmm[3], ABS)
                m = run(mod, ALIAS, {3: SRC}, k={2: 1})
                self.assertEqual(m.xmm[3], qw(0x0000000000000005,
                                              0x8000000000000001))
                m = run(mod, ALIAS_Z, {3: SRC}, k={2: 1})
                self.assertEqual(m.xmm[3], qw(0x0000000000000005, 0))

if __name__ == "__main__":
    unittest.main()
