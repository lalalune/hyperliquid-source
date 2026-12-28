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


# vpaddq xmm1{k2}, xmm2, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF1, 0xED, 0x8A if z else 0x0A, 0xD4, 0xCB]


HIGH = [0x62, 0x51, 0xAD, 0x0F, 0xD4, 0xCB]  # xmm9{k7}, xmm10, xmm11
HIGH_Z = [0x62, 0x51, 0xAD, 0x8F, 0xD4, 0xCB]
MEM = [0x62, 0xF1, 0xED, 0x0A, 0xD4, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF1, 0xED, 0x0A, 0xD4, 0x48, 0x01]  # [rax+16], disp8=1 scaled by 16
MEMNEG = [0x62, 0xF1, 0xED, 0x0A, 0xD4, 0x48, 0xFF]  # [rax-16]
SIB = [0x62, 0xB1, 0xED, 0x0B, 0xD4, 0x0C, 0x01]  # xmm1{k3}, xmm2, [rcx+r8]
ALIAS1 = [0x62, 0xF1, 0xF5, 0x0A, 0xD4, 0xCB]  # xmm1{k2}, xmm1, xmm3
ALIAS2 = [0x62, 0xF1, 0xED, 0x0A, 0xD4, 0xC9]  # xmm1{k2}, xmm2, xmm1
W0 = [0x62, 0xF1, 0x6D, 0x0A, 0xD4, 0xCB]  # EVEX.W=0, native #UD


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
                                 ("vpaddq", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 | 2 << 12 | 1 << 15)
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
                for raw in (W0,
                            [0x62, 0xF1, 0xED, 0x08, 0xD4, 0xCB],
                            [0x62, 0xF1, 0xED, 0x88, 0xD4, 0xCB],
                            [0x62, 0xF1, 0xED, 0x1A, 0xD4, 0xCB],
                            [0x62, 0xF1, 0xED, 0x1A, 0xD4, 0x08],
                            [0x62, 0xF1, 0xED, 0x2A, 0xD4, 0xCB],
                            [0x62, 0xF1, 0xED, 0x4A, 0xD4, 0xCB],
                            [0x62, 0xF1, 0xED, 0x6A, 0xD4, 0xCB],
                            [0x62, 0xF1, 0xED, 0x02, 0xD4, 0xCB],
                            [0x62, 0xF1, 0xEC, 0x0A, 0xD4, 0xCB],
                            [0x62, 0xF1, 0xEE, 0x0A, 0xD4, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x0A, 0xD4, 0xCB],
                            [0x62, 0xF1, 0xE9, 0x0A, 0xD4, 0xCB],
                            [0x62, 0xF0, 0xED, 0x0A, 0xD4, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0xD4, 0xCB],
                            [0x62, 0xF3, 0xED, 0x0A, 0xD4, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0A, 0xD5, 0xCB],
                            [0x62, 0xE1, 0xED, 0x0A, 0xD4, 0xCB],
                            [0x62, 0xB1, 0xED, 0x0A, 0xD4, 0xCB],
                            [0x62, 0xF5, 0xED, 0x0A, 0xD4, 0xCB],
                            [0x66, 0x62, 0xF1, 0xED, 0x0A, 0xD4, 0xCB],
                            [0x48, 0x62, 0xF1, 0xED, 0x0A, 0xD4, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: old dest qwords a,
        # sources s1/s2, wrapping qword
        # sum p = (s1 + s2) mod 2**64 per lane.
        a = [0xA7A6A5A4A3A2A1A0, 0xAFAEADACABAAA9A8]
        s1 = [0xC87F80FEFF020164, 0xBE50B43CFF28FA14]
        s2 = [0x0F818001FF01001E, 0x5F554B41372D2319]
        p = [0xD8010100FE030182, 0x1DA5FF7E36561D2D]
        s1b = [0x6F634221C86400FF, 0x5544332211FA05DE]
        s2b = [0x701E430AC932FF01, 0x560A341412C80664]
        pb = [0xDF81852C91970000, 0xAB4E673624C20C42]
        pm = [0xD2898B09090C0B6E, 0xC85ABE470933041E]
        def select(mask, zero):
            return [p[i] if (mask >> i) & 1 else (0 if zero else a[i])
                    for i in range(2)]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 1, 2, 3, 0x5555, 0xAAAA, 0xFFFC, 0xFFFF):
                    for z in (0, 1):
                        m = run(mod, base(z=z),
                                {1: pack_qwords(a), 2: pack_qwords(s1),
                                 3: pack_qwords(s2)}, k={2: mask})
                        self.assertEqual(m.xmm[1],
                                         pack_qwords(select(mask, z)), (mask, z))
                # mask bits above lane 1 ignored
                m = run(mod, base(), {1: pack_qwords(a), 2: pack_qwords(s1),
                                      3: pack_qwords(s2)}, k={2: 4})
                self.assertEqual(m.xmm[1], pack_qwords(a))
                m = run(mod, base(), {1: pack_qwords(a), 2: pack_qwords(s1),
                                      3: pack_qwords(s2)}, k={2: 0x10003})
                self.assertEqual(m.xmm[1], pack_qwords(p))
                m = run(mod, base(), {1: pack_qwords(a), 2: pack_qwords(s1b),
                                      3: pack_qwords(s2b)}, k={2: 0xFFFF})
                self.assertEqual(m.xmm[1], pack_qwords(pb))
                m = run(mod, HIGH, {9: pack_qwords(a), 10: pack_qwords(s1),
                                    11: pack_qwords(s2)}, k={7: 2})
                self.assertEqual(m.xmm[9], pack_qwords(select(2, 0)))
                m = run(mod, HIGH_Z, {9: pack_qwords(a), 10: pack_qwords(s1),
                                      11: pack_qwords(s2)}, k={7: 2})
                self.assertEqual(m.xmm[9], pack_qwords(select(2, 1)))
                ff = pack_qwords([0x0A0A0A0A0A0A0A0A] * 2)
                m = run(mod, MEM, {1: pack_qwords(a), 2: pack_qwords(s1)},
                        {0: 0x1000}, {0x1000: ff}, k={2: 3})
                self.assertEqual(m.xmm[1], pack_qwords(pm))
                # disp8 probes: qword 6 at +16, qword 2 at -16
                m = run(mod, MEM16, {1: pack_qwords(a), 2: pack_qwords(s1)},
                        {0: 0x1000}, {0x1010: pack_qwords([6, 0])},
                        k={2: 1})
                want = a[:]; want[0] = 0xC87F80FEFF02016A
                self.assertEqual(m.xmm[1], pack_qwords(want))
                m = run(mod, MEMNEG, {1: pack_qwords(a), 2: pack_qwords(s1)},
                        {0: 0x1000}, {0x0FF0: pack_qwords([2, 0])},
                        k={2: 1})
                want = a[:]; want[0] = 0xC87F80FEFF020166
                self.assertEqual(m.xmm[1], pack_qwords(want))
                m = run(mod, SIB, {1: pack_qwords(a), 2: pack_qwords(s1)},
                        {1: 0x1000, 8: 0x10}, {0x1010: ff}, k={3: 2})
                want = a[:]; want[1] = pm[1]
                self.assertEqual(m.xmm[1], pack_qwords(want))
                m = run(mod, ALIAS1, {1: pack_qwords(a), 3: pack_qwords(s2)},
                        k={2: 3})
                want = [0xB72825A6A2A3A1BE, 0x0F03F8EDE2D7CCC1]
                self.assertEqual(m.xmm[1], pack_qwords(want))
                m = run(mod, ALIAS2, {1: pack_qwords(a), 2: pack_qwords(s1)},
                        k={2: 3})
                want = [0x702626A3A2A4A304, 0x6DFF61E9AAD3A3BC]
                self.assertEqual(m.xmm[1], pack_qwords(want))


if __name__ == "__main__":
    unittest.main()
