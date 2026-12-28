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


# vpmulhuw xmm1{k2}, xmm2, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF1, 0x6D, 0x8A if z else 0x0A, 0xE4, 0xCB]


HIGH = [0x62, 0x51, 0x2D, 0x0F, 0xE4, 0xCB]  # xmm9{k7}, xmm10, xmm11
HIGH_Z = [0x62, 0x51, 0x2D, 0x8F, 0xE4, 0xCB]
MEM = [0x62, 0xF1, 0x6D, 0x0A, 0xE4, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF1, 0x6D, 0x0A, 0xE4, 0x48, 0x01]  # [rax+16], disp8=1 scaled by 16
MEMNEG = [0x62, 0xF1, 0x6D, 0x0A, 0xE4, 0x48, 0xFF]  # [rax-16]
SIB = [0x62, 0xB1, 0x6D, 0x0B, 0xE4, 0x0C, 0x01]  # xmm1{k3}, xmm2, [rcx+r8]
ALIAS1 = [0x62, 0xF1, 0x75, 0x0A, 0xE4, 0xCB]  # xmm1{k2}, xmm1, xmm3
ALIAS2 = [0x62, 0xF1, 0x6D, 0x0A, 0xE4, 0xC9]  # xmm1{k2}, xmm2, xmm1
W1 = [0x62, 0xF1, 0xED, 0x0A, 0xE4, 0xCB]  # EVEX.W=1, native same word form


def pack_words(values):
    result = 0
    for lane, value in enumerate(values):
        result |= (value & 0xFFFF) << (16 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpmulhuw", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 | 2 << 12 | 1 << 15)
                row = dec(mod, W1)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpmulhuw", ("x", 1), ("x", 3), 2 | 2 << 12))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10 | 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 | 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 16, False), 7))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.b, ("m", 0, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, 8, 1, 0, False), 2 | 3 << 12))
                # unmasked, z without mask, EVEX.b
                # register/memory, L'L, V'=0
                # (src1 xmm18), pp none/F3/F2,
                # U=0, m-mmmm 00/0F38/0F3A,
                # opcode E5 (vpmulhw), dest17/
                # src2-19, reserved P0 bit,
                # legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF1, 0x6D, 0x08, 0xE4, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x88, 0xE4, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1A, 0xE4, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1A, 0xE4, 0x08],
                            [0x62, 0xF1, 0x6D, 0x2A, 0xE4, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4A, 0xE4, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x6A, 0xE4, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x02, 0xE4, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0A, 0xE4, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0A, 0xE4, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x0A, 0xE4, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0A, 0xE4, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0A, 0xE4, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0xE4, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0A, 0xE4, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0xE5, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0A, 0xE4, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0A, 0xE4, 0xCB],
                            [0x62, 0xF5, 0x6D, 0x0A, 0xE4, 0xCB],
                            [0x66, 0x62, 0xF1, 0x6D, 0x0A, 0xE4, 0xCB],
                            [0x48, 0x62, 0xF1, 0x6D, 0x0A, 0xE4, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: old dest A, src1 S1,
        # src2 S2, unsigned high product P;
        # a set mask lane gets P, a clear
        # lane merges A or zeroes.
        a = [0xA001, 0xA002, 0xA003, 0xA004,
             0xA005, 0xA006, 0xA007, 0xA008]
        s1 = [0xFFFF, 0x8000, 0x1234, 0x00FF,
              0xABCD, 0x0001, 0x7FFF, 0xF000]
        s2 = [0xFFFF, 0x0002, 0x5678, 0xFF00,
              0x1111, 0xFFFF, 0x7FFF, 0x0010]
        p = [0xFFFE, 0x0001, 0x0626, 0x00FE,
             0x0B74, 0x0000, 0x3FFF, 0x000F]
        pm = [0xFFFE, 0x7FFF, 0x1233, 0x00FE,
              0xABCC, 0x0000, 0x7FFE, 0xEFFF]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(), 0xFF, p),
                        (base(z=1), 0xFF, p),
                        (W1, 0xFF, p),
                        (base(), 0, a),
                        (base(z=1), 0, [0] * 8),
                        (base(), 0x1,
                         [p[0]] + a[1:]),
                        (base(z=1), 0x1,
                         [p[0]] + [0] * 7),
                        (base(), 0x55,
                         [p[0], a[1], p[2], a[3],
                          p[4], a[5], p[6], a[7]]),
                        (base(z=1), 0x55,
                         [p[0], 0, p[2], 0,
                          p[4], 0, p[6], 0]),
                        (base(), 0xAA,
                         [a[0], p[1], a[2], p[3],
                          a[4], p[5], a[6], p[7]]),
                        (base(z=1), 0xAA,
                         [0, p[1], 0, p[3],
                          0, p[5], 0, p[7]]),
                        # mask bits above lane 7 ignored
                        (base(), 0x100, a),
                        (base(z=1), 0x100, [0] * 8),
                        (base(), 0x155,
                         [p[0], a[1], p[2], a[3],
                          p[4], a[5], p[6], a[7]]),
                        (base(), 0xFFFF, p)):
                    m = run(mod, raw,
                            {1: pack_words(a), 2: pack_words(s1),
                             3: pack_words(s2)},
                            k={2: mask})
                    self.assertEqual(m.xmm[1], pack_words(want), (raw, mask))
                m = run(mod, HIGH,
                        {9: pack_words(a), 10: pack_words(s1),
                         11: pack_words(s2)},
                        k={7: 0xAA})
                self.assertEqual(m.xmm[9], pack_words(
                    [a[0], p[1], a[2], p[3], a[4], p[5], a[6], p[7]]))
                m = run(mod, HIGH_Z,
                        {9: pack_words(a), 10: pack_words(s1),
                         11: pack_words(s2)},
                        k={7: 0xAA})
                self.assertEqual(m.xmm[9], pack_words(
                    [0, p[1], 0, p[3], 0, p[5], 0, p[7]]))
                # memory second source (all
                # 0xffff), disp8 scaled by 16,
                # SIB index
                ff = pack_words([0xFFFF] * 8)
                m = run(mod, MEM, {1: pack_words(a), 2: pack_words(s1)},
                        {0: 0x1000}, {0x1000: ff}, k={2: 0xAA})
                self.assertEqual(m.xmm[1], pack_words(
                    [a[0], pm[1], a[2], pm[3], a[4], pm[5], a[6], pm[7]]))
                m = run(mod, MEM16, {1: pack_words(a), 2: pack_words(s1)},
                        {0: 0x1000}, {0x1010: ff}, k={2: 0x55})
                self.assertEqual(m.xmm[1], pack_words(
                    [pm[0], a[1], pm[2], a[3], pm[4], a[5], pm[6], a[7]]))
                m = run(mod, MEMNEG, {1: pack_words(a), 2: pack_words(s1)},
                        {0: 0x1000}, {0x0FF0: ff}, k={2: 0x55})
                self.assertEqual(m.xmm[1], pack_words(
                    [pm[0], a[1], pm[2], a[3], pm[4], a[5], pm[6], a[7]]))
                m = run(mod, SIB, {1: pack_words(a), 2: pack_words(s1)},
                        {1: 0x1000, 8: 0x10}, {0x1010: ff}, k={3: 0xAA})
                self.assertEqual(m.xmm[1], pack_words(
                    [a[0], pm[1], a[2], pm[3], a[4], pm[5], a[6], pm[7]]))
                # alias dest = src1 / src2 (native):
                # sources snapshot read before write
                m = run(mod, ALIAS1,
                        {1: pack_words(a), 3: pack_words(s2)}, k={2: 0xAA})
                self.assertEqual(m.xmm[1], pack_words(
                    [a[0], 0x0001, a[2], 0x9F63,
                     a[4], 0xA005, a[6], 0x000A]))
                m = run(mod, ALIAS2,
                        {1: pack_words(a), 2: pack_words(s1)}, k={2: 0xAA})
                self.assertEqual(m.xmm[1], pack_words(
                    [a[0], 0x5001, a[2], 0x009F,
                     a[4], 0x0000, a[6], 0x9607]))


if __name__ == "__main__":
    unittest.main()
