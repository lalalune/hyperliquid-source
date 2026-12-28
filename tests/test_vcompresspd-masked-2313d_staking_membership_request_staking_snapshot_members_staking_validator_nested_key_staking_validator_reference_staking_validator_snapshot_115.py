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


# vcompresspd xmm2{k2}, xmm1 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF2, 0xFD, 0x8A if z else 0x0A, 0x8A, 0xCA]


HIGH = [0x62, 0x52, 0xFD, 0x0F, 0x8A, 0xCB]  # xmm11{k7}, xmm9
HIGH_Z = [0x62, 0x52, 0xFD, 0x8F, 0x8A, 0xCB]
MEM = [0x62, 0xF2, 0xFD, 0x0A, 0x8A, 0x08]  # [rax]{k2}, xmm1
MEM16 = [0x62, 0xF2, 0xFD, 0x0A, 0x8A, 0x48, 0x02]  # [rax+16]
SIB = [0x62, 0xB2, 0xFD, 0x0B, 0x8A, 0x0C, 0x01]  # [rcx+r8]{k3}
ALIAS = [0x62, 0xF2, 0xFD, 0x0A, 0x8A, 0xC9]  # xmm1{k2}, xmm1
ALIAS_Z = [0x62, 0xF2, 0xFD, 0x8A, 0x8A, 0xC9]


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (64 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vcompresspd", ("x", 2), ("x", 1), 2 << 12, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 11), ("x", 9), 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("m", 0, None, 1, 0, False), ("x", 1), 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.a, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 << 12, 7))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.cc),
                                 (("m", 1, 8, 1, 0, False), 3 << 12))
                # unmasked, z without mask, z with memory,
                # EVEX.b (register and memory), L'L,
                # V'=0, reserved vvvv, pp other than 66,
                # W=0 (vcompressps), U=0, m-mmmm
                # 00/0F/0F3A, opcode 8B (vpcompressq),
                # dest xmm18/src xmm17, reserved P0 bit,
                # legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF2, 0xFD, 0x08, 0x8A, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x88, 0x8A, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x8A, 0x8A, 0x08],
                            [0x62, 0xF2, 0xFD, 0x1A, 0x8A, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x1A, 0x8A, 0x08],
                            [0x62, 0xF2, 0xFD, 0x2A, 0x8A, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x4A, 0x8A, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x6A, 0x8A, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x02, 0x8A, 0xCA],
                            [0x62, 0xF2, 0xF5, 0x0A, 0x8A, 0xCA],
                            [0x62, 0xF2, 0xFC, 0x0A, 0x8A, 0xCA],
                            [0x62, 0xF2, 0xFE, 0x0A, 0x8A, 0xCA],
                            [0x62, 0xF2, 0xFF, 0x0A, 0x8A, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x8A, 0xCA],
                            [0x62, 0xF2, 0xF9, 0x0A, 0x8A, 0xCA],
                            [0x62, 0xF0, 0xFD, 0x0A, 0x8A, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x0A, 0x8A, 0xCA],
                            [0x62, 0xF3, 0xFD, 0x0A, 0x8A, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x8B, 0xCA],
                            [0x62, 0xB2, 0xFD, 0x0A, 0x8A, 0xCA],
                            [0x62, 0xE2, 0xFD, 0x0A, 0x8A, 0xCA],
                            [0x62, 0xF6, 0xFD, 0x0A, 0x8A, 0xCA],
                            [0x66, 0x62, 0xF2, 0xFD, 0x0A, 0x8A, 0xCA],
                            [0x48, 0x62, 0xF2, 0xFD, 0x0A, 0x8A, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: src qwords A/B packed
        # contiguously for set mask lanes; old dest
        # distinct qwords. Register tail keeps old
        # merging or zero zeroing; memory receives
        # only the packed qwords.
        A, B = 0xAAAAAAAAAAAAAAAA, 0xBBBBBBBBBBBBBBBB
        o = [0x1111111111111111, 0x2222222222222222]
        src = pack_bits([A, B])
        old = pack_bits(o)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(), 3, [A, B]),
                        (base(z=1), 3, [A, B]),
                        (base(), 0, o),
                        (base(z=1), 0, [0, 0]),
                        (base(), 1, [A, o[1]]),
                        (base(z=1), 1, [A, 0]),
                        (base(), 2, [B, o[1]]),
                        (base(z=1), 2, [B, 0]),
                        # mask bits above lane 1 ignored
                        (base(), 4, o),
                        (base(z=1), 4, [0, 0]),
                        (base(), 5, [A, o[1]]),
                        (base(), 0xFFFF, [A, B])):
                    m = run(mod, raw, {1: src, 2: old}, k={2: mask})
                    self.assertEqual(m.xmm[2], pack_bits(want), (raw, mask))
                m = run(mod, HIGH, {9: src, 11: old}, k={7: 2})
                self.assertEqual(m.xmm[11], pack_bits([B, o[1]]))
                m = run(mod, HIGH_Z, {9: src, 11: old}, k={7: 2})
                self.assertEqual(m.xmm[11], pack_bits([B, 0]))
                # mem128 destination: only packed
                # qwords written, rest untouched
                for mask, want in ((0, o), (1, [A, o[1]]),
                                   (2, [B, o[1]]), (3, [A, B])):
                    m = run(mod, MEM, {1: src}, regs={0: 0x1000},
                            mem={0x1000: old}, k={2: mask})
                    self.assertEqual(m.memory.read(0x1000, 16),
                                     pack_bits(want), mask)
                # alias dest = source (native form;
                # mask 2 packs B, tail is old lane1=B)
                m = run(mod, ALIAS, {1: src}, k={2: 2})
                self.assertEqual(m.xmm[1], pack_bits([B, B]))
                m = run(mod, ALIAS, {1: src}, k={2: 0})
                self.assertEqual(m.xmm[1], src)
                m = run(mod, ALIAS_Z, {1: src}, k={2: 1})
                self.assertEqual(m.xmm[1], pack_bits([A, 0]))


if __name__ == "__main__":
    unittest.main()
