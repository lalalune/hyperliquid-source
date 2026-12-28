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


# vpmaddwd xmm1{k2}, xmm2, xmm3 (merging / zeroing)
BASE = [0x62, 0xF1, 0x6D, 0x0A, 0xF5, 0xCB]
ZERO = [0x62, 0xF1, 0x6D, 0x8A, 0xF5, 0xCB]
HIGH = [0x62, 0x51, 0x2D, 0x0E, 0xF5, 0xCB]  # xmm9{k6}, xmm10, xmm11
MEM = [0x62, 0xF1, 0x6D, 0x0A, 0xF5, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF1, 0x6D, 0x0A, 0xF5, 0x48, 0x01]  # [rax+16]
SIB = [0x62, 0xB1, 0x6D, 0x0B, 0xF5, 0x0C, 0x01]  # {k3} [rcx+r8]
SELF = [0x62, 0xF1, 0x6D, 0x0A, 0xF5, 0xD3]  # xmm2{k2}, xmm2, xmm3


def pack_words(values):
    result = 0
    for lane, value in enumerate(values):
        result |= (value & 0xFFFF) << (16 * lane)
    return result


def pack_dwords(values):
    result = 0
    for lane, value in enumerate(values):
        result |= (value & 0xFFFFFFFF) << (32 * lane)
    return result


# Native vectors: src1 words [1,-2, 32767,-32768,
# 100,-100, 0,12345] by src2 words [3,4, 2,2,
# -100,100, 999,-2] gives dword lanes
# [-5, -2, -20000, -24690]; dest preset below.
SRC1 = pack_words([1, -2, 32767, -32768, 100, -100, 0, 12345])
SRC2 = pack_words([3, 4, 2, 2, -100, 100, 999, -2])
PRESET = pack_dwords([0xA0000000, 0xA1111111, 0xA2222222, 0xA3333333])
FULL = pack_dwords([0xFFFFFFFB, 0xFFFFFFFE, 0xFFFFB1E0, 0xFFFF9F8E])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, BASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpmaddwd", ("x", 1), ("x", 3), 2 << 12 | 2 << 5, 6, 16))
                row = dec(mod, ZERO)
                self.assertEqual(row.cc, 1 << 15 | 2 << 12 | 2 << 5)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 6 << 12 | 10 << 5))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 << 12 | 2 << 5))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size),
                                 (("m", 0, None, 1, 16, False), 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 3 << 12 | 2 << 5))
                # B extension: second source xmm12
                row = dec(mod, [0x62, 0xD1, 0x6D, 0x0A, 0xF5, 0xCC])
                self.assertEqual(row.b, ("x", 12))
                # unmasked, z without mask, EVEX.b
                # (register and memory; no broadcast
                # form), L'L, V'=0 (src1 xmm18), src1
                # xmm17, pp none/F3/F2, W=1 (ignored
                # natively, separate variant), U=0,
                # m-mmmm 00/0F38/0F3A, dest xmm17,
                # src2 xmm20 via X extension, other
                # opcode, reserved P0 bits, legacy
                # prefix or REX before EVEX
                for raw in ([0x62, 0xF1, 0x6D, 0x08, 0xF5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x88, 0xF5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1A, 0xF5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1A, 0xF5, 0x08],
                            [0x62, 0xF1, 0x6D, 0x2A, 0xF5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4A, 0xF5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x6A, 0xF5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x02, 0xF5, 0xCB],
                            [0x62, 0xF1, 0x75, 0x02, 0xF5, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0A, 0xF5, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0A, 0xF5, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x0A, 0xF5, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0A, 0xF5, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0A, 0xF5, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0A, 0xF5, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0xF5, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0A, 0xF5, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0A, 0xF5, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0A, 0xF5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0xF4, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0xF6, 0xCB],
                            [0x62, 0xF5, 0x6D, 0x0A, 0xF5, 0xCB],
                            [0x66, 0x62, 0xF1, 0x6D, 0x0A, 0xF5, 0xCB],
                            [0x48, 0x62, 0xF1, 0x6D, 0x0A, 0xF5, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # merging: mask bits above lane 3 ignored
                for mask, want in (
                        (0, PRESET),
                        (1, pack_dwords([0xFFFFFFFB, 0xA1111111, 0xA2222222, 0xA3333333])),
                        (5, pack_dwords([0xFFFFFFFB, 0xA1111111, 0xFFFFB1E0, 0xA3333333])),
                        (0xA, pack_dwords([0xA0000000, 0xFFFFFFFE, 0xA2222222, 0xFFFF9F8E])),
                        (0xF, FULL), (0x1F, FULL), (0xFFFF, FULL)):
                    m = run(mod, BASE, {1: PRESET, 2: SRC1, 3: SRC2}, k={2: mask})
                    self.assertEqual(m.xmm[1], want, mask)
                # zeroing
                for mask, want in (
                        (0, 0),
                        (1, pack_dwords([0xFFFFFFFB, 0, 0, 0])),
                        (5, pack_dwords([0xFFFFFFFB, 0, 0xFFFFB1E0, 0])),
                        (0xA, pack_dwords([0, 0xFFFFFFFE, 0, 0xFFFF9F8E])),
                        (0xF, FULL)):
                    m = run(mod, ZERO, {1: PRESET, 2: SRC1, 3: SRC2}, k={2: mask})
                    self.assertEqual(m.xmm[1], want, mask)
                # overflow wraps: -32768 * -32768 twice
                minus = pack_words([-32768] * 8)
                m = run(mod, BASE, {1: PRESET, 2: minus, 3: minus}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_dwords([0x80000000] * 4))
                # high registers
                m = run(mod, HIGH, {9: PRESET, 10: SRC1, 11: SRC2}, k={6: 5})
                self.assertEqual(m.xmm[9],
                                 pack_dwords([0xFFFFFFFB, 0xA1111111, 0xFFFFB1E0, 0xA3333333]))
                # destination aliases the first source:
                # sources and old dest read first
                m = run(mod, SELF, {2: SRC1, 3: SRC2}, k={2: 5})
                self.assertEqual(m.xmm[2],
                                 pack_dwords([0xFFFFFFFB, 0x80007FFF, 0xFFFFB1E0, 0x30390000]))
                # mem128 second source
                m = run(mod, MEM, {1: PRESET, 2: SRC1}, regs={0: 0x1000},
                        mem={0x1000: SRC2}, k={2: 5})
                self.assertEqual(m.xmm[1],
                                 pack_dwords([0xFFFFFFFB, 0xA1111111, 0xFFFFB1E0, 0xA3333333]))


if __name__ == "__main__":
    unittest.main()
