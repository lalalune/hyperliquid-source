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


# vpermt2b xmm1{k2}, xmm2, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF2, 0x6D, 0x8A if z else 0x0A, 0x7D, 0xCB]


HIGH = [0x62, 0x52, 0x2D, 0x0F, 0x7D, 0xCB]  # xmm9{k7}, xmm10, xmm11
HIGH_Z = [0x62, 0x52, 0x2D, 0x8F, 0x7D, 0xCB]
MEM = [0x62, 0xF2, 0x6D, 0x0A, 0x7D, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF2, 0x6D, 0x8A, 0x7D, 0x48, 0x01]  # {z} [rax+16]
SIB = [0x62, 0xB2, 0x6D, 0x0B, 0x7D, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS_I = [0x62, 0xF2, 0x6D, 0x0A, 0x7D, 0xD3]  # xmm2{k2}, xmm2, xmm3
ALIAS_S = [0x62, 0xF2, 0x6D, 0x0A, 0x7D, 0xDB]  # xmm3{k2}, xmm2, xmm3


def pack(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (8 * lane)
    return result


D = [0xA0 + i for i in range(16)]
S = [0xB0 + i for i in range(16)]
IDX = [0, 1, 15, 16, 17, 31, 32, 33, 47, 48, 255, 128, 5, 21, 10, 26]
FULL = [0xA0, 0xA1, 0xAF, 0xB0, 0xB1, 0xBF, 0xA0, 0xA1,
        0xAF, 0xB0, 0xBF, 0xA0, 0xA5, 0xB5, 0xAA, 0xBA]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpermt2b", ("x", 1), ("x", 3), 2 << 12 | 2 << 5, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 << 12 | 1 << 15 | 2 << 5)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 7 << 12 | 10 << 5))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 << 12 | 2 << 5))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 << 12 | 1 << 15 | 2 << 5, 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 3 << 12 | 2 << 5))
                # unmasked, z without mask, EVEX.b (register
                # and memory, no broadcast), L'L, V'=0,
                # pp other than 66, W=1 (vpermt2w), U=0,
                # m-mmmm 00/0F/0F3A, opcode 75 (vpermi2b)
                # and 7C, dest/src xmm17/19, reserved P0
                # bit, legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x88, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1A, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1A, 0x7D, 0x08],
                            [0x62, 0xF2, 0x6D, 0x2A, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x4A, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x6A, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x02, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x0A, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0A, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x0A, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x69, 0x0A, 0x7D, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0A, 0x7D, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0x7D, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x75, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x7C, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0A, 0x7D, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0A, 0x7D, 0xCB],
                            [0x62, 0xF6, 0x6D, 0x0A, 0x7D, 0xCB],
                            [0x66, 0x62, 0xF2, 0x6D, 0x0A, 0x7D, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x0A, 0x7D, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: old dest bytes A0..AF (table
        # low), second source B0..BF (table high),
        # index bytes IDX; FULL is the mask-0xFFFF
        # result (index low 5 bits select). Mask bit
        # set takes the permuted byte, clear keeps
        # old dest merging or zero zeroing.
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(), 0xFFFF, FULL),
                        (base(z=1), 0xFFFF, FULL),
                        (base(), 0, D),
                        (base(z=1), 0, [0] * 16),
                        (base(), 0x00FF, FULL[:8] + D[8:]),
                        (base(z=1), 0x00FF, FULL[:8] + [0] * 8),
                        (base(), 0xFF00, D[:8] + FULL[8:]),
                        (base(z=1), 0xFF00, [0] * 8 + FULL[8:]),
                        (base(), 0xAAAA,
                         [D[i] if i % 2 == 0 else FULL[i] for i in range(16)]),
                        (base(z=1), 0xAAAA,
                         [0 if i % 2 == 0 else FULL[i] for i in range(16)]),
                        (base(), 0x5555,
                         [FULL[i] if i % 2 == 0 else D[i] for i in range(16)]),
                        (base(z=1), 0x5555,
                         [FULL[i] if i % 2 == 0 else 0 for i in range(16)])):
                    m = run(mod, raw, {1: pack(D), 2: pack(IDX), 3: pack(S)}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack(want), (raw, mask))
                # high registers (native mask 0x8001)
                m = run(mod, HIGH, {9: pack(D), 10: pack(IDX), 11: pack(S)}, k={7: 0x8001})
                self.assertEqual(m.xmm[9], pack(D[:15] + [FULL[15]]))
                m = run(mod, HIGH_Z, {9: pack(D), 10: pack(IDX), 11: pack(S)}, k={7: 0x8001})
                self.assertEqual(m.xmm[9], pack([FULL[0]] + [0] * 14 + [FULL[15]]))
                # mem128 second source (native mask 0x0F0F)
                m = run(mod, MEM, {1: pack(D), 2: pack(IDX)}, regs={0: 0x1000},
                        mem={0x1000: pack(S)}, k={2: 0x0F0F})
                self.assertEqual(m.xmm[1], pack(
                    [FULL[i] if (0x0F0F >> i) & 1 else D[i] for i in range(16)]))
                # alias dest = index (native mask 0x00FF:
                # table low is the index bytes themselves)
                m = run(mod, ALIAS_I, {2: pack(IDX), 3: pack(S)}, k={2: 0x00FF})
                self.assertEqual(m.xmm[2], pack(
                    [0x00, 0x01, 0x1A, 0xB0, 0xB1, 0xBF, 0x00, 0x01] + IDX[8:]))
                # alias dest = second source (native mask
                # 0xFFFF: both table halves are S)
                m = run(mod, ALIAS_S, {2: pack(IDX), 3: pack(S)}, k={2: 0xFFFF})
                self.assertEqual(m.xmm[3], pack(
                    [0xB0, 0xB1, 0xBF, 0xB0, 0xB1, 0xBF, 0xB0, 0xB1,
                     0xBF, 0xB0, 0xBF, 0xB0, 0xB5, 0xB5, 0xBA, 0xBA]))



if __name__ == "__main__":
    unittest.main()
