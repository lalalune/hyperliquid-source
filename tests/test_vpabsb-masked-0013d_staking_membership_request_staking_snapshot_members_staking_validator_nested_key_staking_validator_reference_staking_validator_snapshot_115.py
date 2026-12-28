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


# vpabsb xmm2{k2}, xmm1 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF2, 0x7D, 0x8A if z else 0x0A, 0x1C, 0xD1]


W1 = [0x62, 0xF2, 0xFD, 0x0A, 0x1C, 0xD1]  # W=1, native same
HIGH = [0x62, 0x52, 0x7D, 0x0F, 0x1C, 0xD9]  # xmm11{k7}, xmm9
HIGH_Z = [0x62, 0x52, 0x7D, 0x8F, 0x1C, 0xD9]
MEM = [0x62, 0xF2, 0x7D, 0x0A, 0x1C, 0x10]  # xmm2{k2}, [rax]
MEM16 = [0x62, 0xF2, 0x7D, 0x0A, 0x1C, 0x50, 0x01]  # [rax+16]
MEMNEG = [0x62, 0xF2, 0x7D, 0x0A, 0x1C, 0x50, 0xFF]  # [rax-16]
SIB = [0x62, 0xB2, 0x7D, 0x0A, 0x1C, 0x14, 0x01]  # [rcx+r8]
ALIAS = [0x62, 0xF2, 0x7D, 0x0A, 0x1C, 0xC9]  # xmm1{k2}, xmm1
ALIAS_Z = [0x62, 0xF2, 0x7D, 0x8A, 0x1C, 0xC9]
S = [0x80, 0xFF, 0x01, 0x7F, 0x81, 0x00, 0xFE, 0x02,
     0x9C, 0x64, 0xC8, 0x38, 0xAA, 0x55, 0xF0, 0x10]
ABS = [0x80, 0x01, 0x01, 0x7F, 0x7F, 0x00, 0x02, 0x02,
       0x64, 0x64, 0x38, 0x38, 0x56, 0x55, 0x10, 0x10]
OLD = [0xA0 + i for i in range(16)]


def pack(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (8 * lane)
    return result


SRC = pack(S)


def masked(mask, z=0):
    return [ABS[i] if (mask >> i) & 1 else (0 if z else OLD[i])
            for i in range(16)]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpabsb", ("x", 2), ("x", 1), 2 << 12, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 << 12 | 1 << 15)
                row = dec(mod, W1)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 2), ("x", 1), 2 << 12))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 11), ("x", 9), 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 2), ("m", 0, None, 1, 0, False), 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size),
                                 (("m", 0, None, 1, 16, False), 7))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.b, ("m", 0, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 2), ("m", 1, 8, 1, 0, False), 2 << 12))
                # unmasked, z without mask,
                # EVEX.b (register and memory),
                # L'L, V'=0, reserved vvvv, pp
                # other than 66, U=0, m-mmmm
                # 00/0F/0F3A, opcode 1D (vpabsw)/
                # 1E (vpabsd), dest xmm18/src
                # xmm17, reserved P0 bit, legacy
                # prefix or REX before EVEX
                for raw in ([0x62, 0xF2, 0x7D, 0x08, 0x1C, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x88, 0x1C, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x1A, 0x1C, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x1A, 0x1C, 0x10],
                            [0x62, 0xF2, 0x7D, 0x2A, 0x1C, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x4A, 0x1C, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x6A, 0x1C, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x02, 0x1C, 0xD1],
                            [0x62, 0xF2, 0x75, 0x0A, 0x1C, 0xD1],
                            [0x62, 0xF2, 0x7C, 0x0A, 0x1C, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x1C, 0xD1],
                            [0x62, 0xF2, 0x7F, 0x0A, 0x1C, 0xD1],
                            [0x62, 0xF2, 0x79, 0x0A, 0x1C, 0xD1],
                            [0x62, 0xF0, 0x7D, 0x0A, 0x1C, 0xD1],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x1C, 0xD1],
                            [0x62, 0xF3, 0x7D, 0x0A, 0x1C, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x1D, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x1E, 0xD1],
                            [0x62, 0xE2, 0x7D, 0x0A, 0x1C, 0xD1],
                            [0x62, 0xB2, 0x7D, 0x0A, 0x1C, 0xD1],
                            [0x62, 0xF6, 0x7D, 0x0A, 0x1C, 0xD1],
                            [0x66, 0x62, 0xF2, 0x7D, 0x0A, 0x1C, 0xD1],
                            [0x48, 0x62, 0xF2, 0x7D, 0x0A, 0x1C, 0xD1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: signed source bytes
        # S, absolute values ABS (0x80 stays
        # 0x80), old dest OLD. Set mask lanes
        # take ABS, clear lanes keep OLD
        # merging or zero zeroing.
        old = pack(OLD)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 0xFFFF, 0x00FF, 0xFF00,
                             0xAAAA, 0x5555, 0x0001, 0x8000):
                    m = run(mod, base(), {1: SRC, 2: old}, k={2: mask})
                    self.assertEqual(m.xmm[2], pack(masked(mask)), mask)
                    m = run(mod, base(z=1), {1: SRC, 2: old}, k={2: mask})
                    self.assertEqual(m.xmm[2], pack(masked(mask, 1)), mask)
                    m = run(mod, MEM, {2: old}, regs={0: 0x1000},
                            mem={0x1000: SRC}, k={2: mask})
                    self.assertEqual(m.xmm[2], pack(masked(mask)), mask)
                # W=1 executes natively, same result
                m = run(mod, W1, {1: SRC, 2: old}, k={2: 0xAAAA})
                self.assertEqual(m.xmm[2], pack(masked(0xAAAA)))
                m = run(mod, HIGH, {9: SRC, 11: old}, k={7: 0x5555})
                self.assertEqual(m.xmm[11], pack(masked(0x5555)))
                m = run(mod, HIGH_Z, {9: SRC, 11: old}, k={7: 0x5555})
                self.assertEqual(m.xmm[11], pack(masked(0x5555, 1)))
                m = run(mod, MEM16, {2: old}, regs={0: 0x1000},
                        mem={0x1010: SRC}, k={2: 0x00FF})
                self.assertEqual(m.xmm[2], pack(masked(0x00FF)))
                m = run(mod, SIB, {2: old}, regs={1: 0x1000, 8: 0x10},
                        mem={0x1010: SRC}, k={2: 0xFF00})
                self.assertEqual(m.xmm[2], pack(masked(0xFF00)))
                # alias dest = source (native form)
                m = run(mod, ALIAS, {1: SRC}, k={2: 0xAAAA})
                want = [ABS[i] if i % 2 else S[i] for i in range(16)]
                self.assertEqual(m.xmm[1], pack(want))
                m = run(mod, ALIAS, {1: SRC}, k={2: 0})
                self.assertEqual(m.xmm[1], SRC)
                m = run(mod, ALIAS_Z, {1: SRC}, k={2: 0xFFFF})
                self.assertEqual(m.xmm[1], pack(ABS))


if __name__ == "__main__":
    unittest.main()
