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


# vpexpandq xmm1{k2}, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF2, 0xFD, 0x8A if z else 0x0A, 0x89, 0xCB]


HIGH = [0x62, 0x52, 0xFD, 0x0F, 0x89, 0xCB]  # xmm9{k7}, xmm11
HIGH_Z = [0x62, 0x52, 0xFD, 0x8F, 0x89, 0xCB]
MEM = [0x62, 0xF2, 0xFD, 0x0A, 0x89, 0x08]  # xmm1{k2}, [rax]
MEM_Z = [0x62, 0xF2, 0xFD, 0x8A, 0x89, 0x08]
MEM16 = [0x62, 0xF2, 0xFD, 0x0A, 0x89, 0x48, 0x02]  # [rax+16], disp8=2 scaled by 8
MEMNEG = [0x62, 0xF2, 0xFD, 0x0A, 0x89, 0x48, 0xFE]  # [rax-16]
SIB = [0x62, 0xB2, 0xFD, 0x0B, 0x89, 0x0C, 0x01]  # [rcx+r8]{k3}
ALIAS = [0x62, 0xF2, 0xFD, 0x0A, 0x89, 0xC9]  # xmm1{k2}, xmm1
ALIAS_Z = [0x62, 0xF2, 0xFD, 0x8A, 0x89, 0xC9]


def pack_qwords(values):
    result = 0
    for lane, value in enumerate(values):
        result |= (value & 0xFFFFFFFFFFFFFFFF) << (64 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpexpandq", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 | 1 << 3)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc), (("x", 9), ("x", 11), 7))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 16, False), 7))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.b, ("m", 0, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc), (("m", 1, 8, 1, 0, False), 3))
                # unmasked, z without mask, EVEX.b
                # register/memory, L'L, V'=0,
                # vvvv not 1111, pp none/F3/F2,
                # W=0 (vpexpandd), fixed-bit clear,
                # m-mmmm 00/0F/0F3A, opcode 88
                # (vexpandpd)/87, dest17/src19,
                # reserved P0 bit, legacy prefix
                # or REX before EVEX
                for raw in ([0x62, 0xF2, 0xFD, 0x08, 0x89, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x88, 0x89, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x1A, 0x89, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x1A, 0x89, 0x08],
                            [0x62, 0xF2, 0xFD, 0x2A, 0x89, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x4A, 0x89, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x6A, 0x89, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x02, 0x89, 0xCB],
                            [0x62, 0xF2, 0xF5, 0x0A, 0x89, 0xCB],
                            [0x62, 0xF2, 0xFC, 0x0A, 0x89, 0xCB],
                            [0x62, 0xF2, 0xFE, 0x0A, 0x89, 0xCB],
                            [0x62, 0xF2, 0xFF, 0x0A, 0x89, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x89, 0xCB],
                            [0x62, 0xF2, 0xF9, 0x0A, 0x89, 0xCB],
                            [0x62, 0xF0, 0xFD, 0x0A, 0x89, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x0A, 0x89, 0xCB],
                            [0x62, 0xF3, 0xFD, 0x0A, 0x89, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x88, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x87, 0xCB],
                            [0x62, 0xE2, 0xFD, 0x0A, 0x89, 0xCB],
                            [0x62, 0xB2, 0xFD, 0x0A, 0x89, 0xCB],
                            [0x62, 0xF6, 0xFD, 0x0A, 0x89, 0xCB],
                            [0x66, 0x62, 0xF2, 0xFD, 0x0A, 0x89, 0xCB],
                            [0x48, 0x62, 0xF2, 0xFD, 0x0A, 0x89, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: old dest A, source S;
        # set mask lanes take source qwords
        # sequentially (mask 0x2 -> old0, S0),
        # clear lanes merge or zero.
        a = [0xA000000000000001, 0xA000000000000002]
        s = [0x1111111111111111, 0x2222222222222222]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(), 0x3, s),
                        (base(z=1), 0x3, s),
                        (base(), 0, a),
                        (base(z=1), 0, [0, 0]),
                        (base(), 0x1, [s[0], a[1]]),
                        (base(z=1), 0x1, [s[0], 0]),
                        (base(), 0x2, [a[0], s[0]]),
                        (base(z=1), 0x2, [0, s[0]]),
                        # mask bits above lane 1 ignored
                        (base(), 0x4, a),
                        (base(z=1), 0x4, [0, 0]),
                        (base(), 0x5, [s[0], a[1]]),
                        (base(), 0xFFFF, s)):
                    m = run(mod, raw, {1: pack_qwords(a), 3: pack_qwords(s)},
                            k={2: mask})
                    self.assertEqual(m.xmm[1], pack_qwords(want), (raw, mask))
                m = run(mod, HIGH, {9: pack_qwords(a), 11: pack_qwords(s)},
                        k={7: 0x2})
                self.assertEqual(m.xmm[9], pack_qwords([a[0], s[0]]))
                m = run(mod, HIGH_Z, {9: pack_qwords(a), 11: pack_qwords(s)},
                        k={7: 0x2})
                self.assertEqual(m.xmm[9], pack_qwords([0, s[0]]))
                m = run(mod, MEM, {1: pack_qwords(a)}, {0: 0x1000},
                        {0x1000: pack_qwords(s)}, k={2: 0x2})
                self.assertEqual(m.xmm[1], pack_qwords([a[0], s[0]]))
                m = run(mod, MEM_Z, {1: pack_qwords(a)}, {0: 0x1000},
                        {0x1000: pack_qwords(s)}, k={2: 0x2})
                self.assertEqual(m.xmm[1], pack_qwords([0, s[0]]))
                m = run(mod, MEM16, {1: pack_qwords(a)}, {0: 0x1000},
                        {0x1010: pack_qwords(s)}, k={2: 0x3})
                self.assertEqual(m.xmm[1], pack_qwords(s))
                m = run(mod, SIB, {1: pack_qwords(a)}, {1: 0x1000, 8: 0x10},
                        {0x1010: pack_qwords(s)}, k={3: 0x2})
                self.assertEqual(m.xmm[1], pack_qwords([a[0], s[0]]))
                # alias dest = source (native): source
                # snapshot read before write
                m = run(mod, ALIAS, {1: pack_qwords(a)}, k={2: 0x2})
                self.assertEqual(m.xmm[1], pack_qwords([a[0], a[0]]))
                m = run(mod, ALIAS_Z, {1: pack_qwords(a)}, k={2: 0x2})
                self.assertEqual(m.xmm[1], pack_qwords([0, a[0]]))
                m = run(mod, ALIAS, {1: pack_qwords(a)}, k={2: 0x1})
                self.assertEqual(m.xmm[1], pack_qwords([a[0], a[1]]))


if __name__ == "__main__":
    unittest.main()
