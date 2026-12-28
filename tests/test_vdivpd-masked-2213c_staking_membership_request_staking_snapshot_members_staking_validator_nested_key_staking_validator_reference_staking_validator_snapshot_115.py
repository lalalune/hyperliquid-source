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


# vdivpd xmm1{k2}, xmm2, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF1, 0xED, 0x8A if z else 0x0A, 0x5E, 0xCB]


HIGH = [0x62, 0x51, 0xAD, 0x0F, 0x5E, 0xCB]  # xmm9{k7}, xmm10, xmm11
HIGH_Z = [0x62, 0x51, 0xAD, 0x8F, 0x5E, 0xCB]
MEM = [0x62, 0xF1, 0xED, 0x0A, 0x5E, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF1, 0xED, 0x8A, 0x5E, 0x48, 0x01]  # {z} [rax+16]
SIB = [0x62, 0xB1, 0xED, 0x0B, 0x5E, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS1 = [0x62, 0xF1, 0xED, 0x0A, 0x5E, 0xD3]  # xmm2{k2}, xmm2, xmm3
ALIAS1_Z = [0x62, 0xF1, 0xED, 0x8A, 0x5E, 0xD3]
ALIAS2 = [0x62, 0xF1, 0xED, 0x0A, 0x5E, 0xDB]  # xmm3{k2}, xmm2, xmm3
ALIAS2_Z = [0x62, 0xF1, 0xED, 0x8A, 0x5E, 0xDB]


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
                                 ("vdivpd", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 | 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10 | 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 | 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 | 2 << 12 | 1 << 15, 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 2 | 3 << 12))
                # unmasked, z without mask, EVEX.b (register
                # and broadcast mem), L'L, V'=0, pp 66/F3/F2
                # at W=0/W=1, W=0 pp none (vdivps), U=0,
                # m-mmmm 00/0F38/0F3A, opcodes 58 (vaddpd), 59 (vmulpd),
                # 5C (vsubpd),
                # dest/src2
                # xmm17/19, reserved P0 bit, legacy prefix
                # or REX before EVEX
                for raw in ([0x62, 0xF1, 0xED, 0x08, 0x5E, 0xCB],
                            [0x62, 0xF1, 0xED, 0x88, 0x5E, 0xCB],
                            [0x62, 0xF1, 0xED, 0x1A, 0x5E, 0xCB],
                            [0x62, 0xF1, 0xED, 0x1A, 0x5E, 0x08],
                            [0x62, 0xF1, 0xED, 0x2A, 0x5E, 0xCB],
                            [0x62, 0xF1, 0xED, 0x4A, 0x5E, 0xCB],
                            [0x62, 0xF1, 0xED, 0x6A, 0x5E, 0xCB],
                            [0x62, 0xF1, 0xED, 0x02, 0x5E, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xF1, 0xEC, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xF1, 0xEE, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xF1, 0xE9, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xF0, 0xED, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xF3, 0xED, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0A, 0x58, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0A, 0x5C, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0A, 0x59, 0xCB],
                            [0x62, 0xE1, 0xED, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xB1, 0xED, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xF5, 0xED, 0x0A, 0x5E, 0xCB],
                            [0x66, 0x62, 0xF1, 0xED, 0x0A, 0x5E, 0xCB],
                            [0x48, 0x62, 0xF1, 0xED, 0x0A, 0x5E, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: src1=[6.0,-24.0],
        # src2=[2.0,8.0], quotients [3.0,-3.0];
        # old dest distinct qwords. Mask bit
        # set takes the quotient, clear
        # keeps old
        # dest merging or zero zeroing.
        s1 = pack_bits([0x4018000000000000, 0xC038000000000000])
        s2 = pack_bits([0x4000000000000000, 0x4020000000000000])
        old = pack_bits([0x1111111111111111, 0x2222222222222222])
        quots = [0x4008000000000000, 0xC008000000000000]
        oldd = [0x1111111111111111, 0x2222222222222222]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(), 3, quots),
                        (base(z=1), 3, quots),
                        (base(), 0, oldd),
                        (base(z=1), 0, [0, 0]),
                        (base(), 1, [quots[0], oldd[1]]),
                        (base(z=1), 1, [quots[0], 0]),
                        (base(), 2, [oldd[0], quots[1]]),
                        (base(z=1), 2, [0, quots[1]]),
                        # mask bits above lane 1 ignored
                        (base(), 4, oldd),
                        (base(z=1), 4, [0, 0]),
                        (base(), 5, [quots[0], oldd[1]]),
                        (base(), 0xFFFF, quots)):
                    m = run(mod, raw, {1: old, 2: s1, 3: s2}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack_bits(want), (raw, mask))
                m = run(mod, HIGH, {9: old, 10: s1, 11: s2}, k={7: 1})
                self.assertEqual(m.xmm[9], pack_bits([quots[0], oldd[1]]))
                m = run(mod, HIGH_Z, {9: old, 10: s1, 11: s2}, k={7: 1})
                self.assertEqual(m.xmm[9], pack_bits([quots[0], 0]))
                # mem128 second source (native [rax]=src2)
                m = run(mod, MEM, {1: old, 2: s1}, regs={0: 0x1000},
                        mem={0x1000: s2}, k={2: 1})
                self.assertEqual(m.xmm[1], pack_bits([quots[0], oldd[1]]))
                # alias dest = src1 / src2 (native)
                m = run(mod, ALIAS1, {2: s1, 3: s2}, k={2: 1})
                self.assertEqual(m.xmm[2], pack_bits(
                    [quots[0], 0xC038000000000000]))
                m = run(mod, ALIAS1, {2: s1, 3: s2}, k={2: 0})
                self.assertEqual(m.xmm[2], s1)
                m = run(mod, ALIAS1_Z, {2: s1, 3: s2}, k={2: 1})
                self.assertEqual(m.xmm[2], pack_bits([quots[0], 0]))
                m = run(mod, ALIAS2, {2: s1, 3: s2}, k={2: 1})
                self.assertEqual(m.xmm[3], pack_bits(
                    [quots[0], 0x4020000000000000]))
                m = run(mod, ALIAS2, {2: s1, 3: s2}, k={2: 3})
                self.assertEqual(m.xmm[3], pack_bits(quots))
                m = run(mod, ALIAS2_Z, {2: s1, 3: s2}, k={2: 2})
                self.assertEqual(m.xmm[3], pack_bits([0, quots[1]]))
                # division by zero: signed infinity (native)
                m = run(mod, base(), {1: old, 2: pack_bits([0x4000000000000000, 0xC000000000000000]), 3: pack_bits([0, 0])}, k={2: 3})
                self.assertEqual(m.xmm[1], pack_bits([0x7FF0000000000000, 0xFFF0000000000000]))
                # division by -0.0 flips the infinity signs (native)
                m = run(mod, base(), {1: old, 2: pack_bits([0x4000000000000000, 0xC000000000000000]), 3: pack_bits([0x8000000000000000, 0x8000000000000000])}, k={2: 3})
                self.assertEqual(m.xmm[1], pack_bits([0xFFF0000000000000, 0x7FF0000000000000]))
                # 0/0 and -0/-0 give the indefinite QNaN (native)
                m = run(mod, base(), {1: old, 2: pack_bits([0, 0x8000000000000000]), 3: pack_bits([0, 0x8000000000000000])}, k={2: 3})
                self.assertEqual(m.xmm[1], pack_bits([0xFFF8000000000000, 0xFFF8000000000000]))
                # inf/inf gives the indefinite QNaN (native)
                m = run(mod, base(), {1: old, 2: pack_bits([0x7FF0000000000000, 0xFFF0000000000000]), 3: pack_bits([0x7FF0000000000000, 0xFFF0000000000000])}, k={2: 3})
                self.assertEqual(m.xmm[1], pack_bits([0xFFF8000000000000, 0xFFF8000000000000]))
                # inf/0 gives signed infinity (native)
                m = run(mod, base(), {1: old, 2: pack_bits([0x7FF0000000000000, 0xFFF0000000000000]), 3: pack_bits([0, 0])}, k={2: 3})
                self.assertEqual(m.xmm[1], pack_bits([0x7FF0000000000000, 0xFFF0000000000000]))
                # finite/inf gives signed zero (native)
                m = run(mod, base(), {1: old, 2: pack_bits([0x3FF0000000000000, 0xBFF0000000000000]), 3: pack_bits([0x7FF0000000000000, 0xFFF0000000000000])}, k={2: 3})
                self.assertEqual(m.xmm[1], pack_bits([0, 0]))
                # finite/inf signed zero, other signs (native)
                m = run(mod, base(), {1: old, 2: pack_bits([0xBFF0000000000000, 0x3FF0000000000000]), 3: pack_bits([0x7FF0000000000000, 0xFFF0000000000000])}, k={2: 3})
                self.assertEqual(m.xmm[1], pack_bits([0x8000000000000000, 0x8000000000000000]))
                # overflow to signed infinity (native)
                m = run(mod, base(), {1: old, 2: pack_bits([0x7FEFFFFFFFFFFFFF, 0xFFEFFFFFFFFFFFFF]), 3: pack_bits([0x3FE0000000000000, 0x3FE0000000000000])}, k={2: 3})
                self.assertEqual(m.xmm[1], pack_bits([0x7FF0000000000000, 0xFFF0000000000000]))
                # denormal scaling and signed zero (native)
                m = run(mod, base(), {1: old, 2: pack_bits([1, 0x8000000000000001]), 3: pack_bits([0x3FE0000000000000, 0x3FE0000000000000])}, k={2: 3})
                self.assertEqual(m.xmm[1], pack_bits([2, 0x8000000000000002]))
                m = run(mod, base(), {1: old, 2: pack_bits([1, 0x8000000000000001]), 3: pack_bits([0x4000000000000000, 0x4000000000000000])}, k={2: 3})
                self.assertEqual(m.xmm[1], pack_bits([0, 0x8000000000000000]))
                m = run(mod, base(), {1: old, 2: pack_bits([0x8000000000000000, 0]), 3: pack_bits([0xC020000000000000, 0xC020000000000000])}, k={2: 3})
                self.assertEqual(m.xmm[1], pack_bits([0, 0x8000000000000000]))
                m = run(mod, base(), {1: old, 2: pack_bits([0x8000000000000000, 0]), 3: pack_bits([0xC020000000000000, 0xC020000000000000])}, k={2: 3})
                self.assertEqual(m.xmm[1], pack_bits([0, 0x8000000000000000]))



if __name__ == "__main__":
    unittest.main()
