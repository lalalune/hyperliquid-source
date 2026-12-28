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


# vptestnmq k1{k2}, xmm2, xmm3 (masked, k destination)
def base():
    return [0x62, 0xF2, 0xEE, 0x0A, 0x27, 0xCB]


HIGH = [0x62, 0xD2, 0xAE, 0x0E, 0x27, 0xFB]  # k7{k6}, xmm10, xmm11
MEM = [0x62, 0xF2, 0xEE, 0x0A, 0x27, 0x08]  # k1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF2, 0xEE, 0x0A, 0x27, 0x48, 0x01]  # [rax+16]
SIB = [0x62, 0xB2, 0xEE, 0x0B, 0x27, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS = [0x62, 0xF2, 0xEE, 0x09, 0x27, 0xCB]  # k1{k1}, xmm2, xmm3
DESTK0 = [0x62, 0xF2, 0xEE, 0x0A, 0x27, 0xC3]  # k0{k2}, xmm2, xmm3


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
                                 ("vptestnmq", ("k", 1), ("x", 3), 2 | 2 << 12, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 7), ("x", 11), 10 | 6 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 1), ("m", 0, None, 1, 0, False), 2 | 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 | 2 << 12, 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 2 | 3 << 12))
                # unmasked, z (masked and unmasked),
                # EVEX.b (register and broadcast
                # mem), L'L, V'=0, pp none/F3/F2,
                # W=0 (vptestnmd), U=0, m-mmmm
                # 00/0F/0F3A, opcode 26/28, R/R'
                # clear, src2 xmm19, reserved P0
                # bit, legacy prefix or REX
                for raw in ([0x62, 0xF2, 0xEE, 0x08, 0x27, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x8A, 0x27, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x88, 0x27, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x1A, 0x27, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x1A, 0x27, 0x08],
                            [0x62, 0xF2, 0xEE, 0x2A, 0x27, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x4A, 0x27, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x6A, 0x27, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x02, 0x27, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF2, 0xEA, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF0, 0xEE, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF1, 0xEE, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF3, 0xEE, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x0A, 0x26, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x0A, 0x28, 0xCB],
                            [0x62, 0x72, 0xEE, 0x0A, 0x27, 0xCB],
                            [0x62, 0xE2, 0xEE, 0x0A, 0x27, 0xCB],
                            [0x62, 0x92, 0xEE, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF6, 0xEE, 0x0A, 0x27, 0xCB],
                            [0x66, 0x62, 0xF2, 0xEE, 0x0A, 0x27, 0xCB],
                            [0x48, 0x62, 0xF2, 0xEE, 0x0A, 0x27, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: src1 qwords
        # [0, 0x123456789ABCDEF0], src2
        # [0xFFFFFFFFFFFFFFFF,
        # 0x123456789ABCDEF0]; AND is zero
        # in lane 0 only, so the unmasked
        # result is 0x1. A lane whose mask
        # bit is clear is zeroed in the k
        # destination (no merging), and
        # bits above lane 1 are zeroed.
        s1 = pack_bits([0, 0x123456789ABCDEF0])
        s2 = pack_bits([0xFFFFFFFFFFFFFFFF, 0x123456789ABCDEF0])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask, want in ((3, 1), (0, 0), (1, 1), (2, 0),
                                   (0xFFFFFFFFFFFFFFFD, 1)):
                    m = run(mod, base(), {2: s1, 3: s2},
                            k={1: 0xFFFFFFFFFFFFFFFA, 2: mask})
                    self.assertEqual(m.k[1], want, mask)
                m = run(mod, HIGH, {10: s1, 11: s2}, k={7: 10, 6: 1})
                self.assertEqual(m.k[7], 1)
                m = run(mod, MEM, {2: s1}, regs={0: 0x1000},
                        mem={0x1000: s2}, k={1: 10, 2: 1})
                self.assertEqual(m.k[1], 1)
                # destination is the writemask itself
                m = run(mod, ALIAS, {2: s1, 3: s2}, k={1: 1})
                self.assertEqual(m.k[1], 1)
                m = run(mod, ALIAS, {2: s1, 3: s2}, k={1: 2})
                self.assertEqual(m.k[1], 0)
                m = run(mod, DESTK0, {2: s1, 3: s2}, k={0: 10, 2: 1})
                self.assertEqual(m.k[0], 1)


if __name__ == "__main__":
    unittest.main()
