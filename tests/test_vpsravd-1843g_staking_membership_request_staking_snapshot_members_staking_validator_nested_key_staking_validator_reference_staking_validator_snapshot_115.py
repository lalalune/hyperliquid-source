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
    machine.k = [0] * 8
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


# vpsravd xmm1{k3}, xmm2, xmm3 (+{z})
CASES = {"vpsravd": [0x62, 0xF2, 0x6D, 0x0B, 0x46, 0xCB],
         "vpsravdz": [0x62, 0xF2, 0x6D, 0x8B, 0x46, 0xCB]}


def packd(lanes):
    return sum((v & 0xFFFFFFFF) << (32 * i)
               for i, v in enumerate(lanes))


OLD = packd([0xA0000000, 0xA1111111, 0xA2222222, 0xA3333333])
S1 = packd([0x80000001, 0x00000001, 0xFFFFFFFF, 0x7FFFFFFF])
CNT = packd([0, 1, 31, 32])
CNT2 = packd([33, 63, 64, 0xFFFFFFFF])
MASK = 0xB


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, "vpsravd")
                    self.assertEqual(row.size, len(raw))
                    z = 1 << 16 if name.endswith("z") else 0
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3),
                                      2 | (3 << 8) | z))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x8F, 0x46, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vpsravd", "m", 16,
                                  2 | (7 << 8) | (1 << 16), 7))
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x09, 0x46, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpsravd", "m", -16, 2 | (1 << 8)))
                # broadcast m32 count, disp8 x4
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x1B, 0x46, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpsravd", "m", 4,
                                  2 | (3 << 8) | (1 << 17)))
                row = dec(mod, [0x62, 0x52, 0x0D, 0x0B, 0x46, 0xFD])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 15), ("x", 13), 14 | (3 << 8)))
                # aaa=0 unmasked (+{z}), 256/512-bit,
                # broadcast b=1 register form, V'
                # cleared (source1 above xmm15),
                # wrong pp (none/F3/F2), U=0, W=1
                # (vpsravq), wrong mm (0F/0F3A/none),
                # wrong opcode (45 vpsrlvd/47),
                # R' cleared (dest above xmm15),
                # X cleared (source2 above xmm15).
                for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x88, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x2B, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x4B, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1B, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x03, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x0B, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0B, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x0B, 0x46, 0xCB],
                            [0x62, 0xF2, 0x69, 0x0B, 0x46, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0B, 0x46, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0x46, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x46, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x45, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x47, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0B, 0x46, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0B, 0x46, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native vectors: old a0000000
            # a1111111 a2222222 a3333333, source1
            # 80000001 00000001 ffffffff 7fffffff,
            # counts 0 1 31 32 unless noted,
            # mask 0xb unless noted.
            cases = [
                ("cnt", CASES["vpsravd"], MASK, CNT,
                 [0x80000001, 0, 0xA2222222, 0]),
                ("cnt-z", CASES["vpsravdz"], MASK, CNT,
                 [0x80000001, 0, 0, 0]),
                ("cnt-full", CASES["vpsravd"], 0xF, CNT,
                 [0x80000001, 0, 0xFFFFFFFF, 0]),
                ("cnt2", CASES["vpsravd"], MASK, CNT2,
                 [0xFFFFFFFF, 0, 0xA2222222, 0]),
                ("cnt2-full", CASES["vpsravd"], 0xF, CNT2,
                 [0xFFFFFFFF, 0, 0xFFFFFFFF, 0]),
                ("cnt-mask0", CASES["vpsravd"], 0, CNT,
                 [0xA0000000, 0xA1111111,
                  0xA2222222, 0xA3333333]),
                ("cnt-mask0-z", CASES["vpsravdz"], 0, CNT,
                 [0, 0, 0, 0]),
                ("cnt-mask-ffff", CASES["vpsravd"], 0xFFFF, CNT,
                 [0x80000001, 0, 0xFFFFFFFF, 0]),
            ]
            for name, raw, mask, cnt, expect in cases:
                with self.subTest(mod=mod.__name__, op=name):
                    m = run(mod, raw, {1: OLD, 2: S1, 3: cnt},
                            k={3: mask})
                    self.assertEqual(m.xmm[1], packd(expect))
            with self.subTest(mod=mod.__name__, op="mem-k7z"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x8F, 0x46, 0x48, 0x01],
                        {1: OLD, 2: S1}, {0: 0x1000},
                        {0x1010: CNT}, k={7: MASK})
                self.assertEqual(m.xmm[1], packd(
                    [0x80000001, 0, 0, 0]))
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x09, 0x46, 0x48, 0xFF],
                        {1: OLD, 2: S1}, {0: 0x1000},
                        {0x0FF0: CNT}, k={1: MASK})
                self.assertEqual(m.xmm[1], packd(
                    [0x80000001, 0, 0xA2222222, 0]))
            with self.subTest(mod=mod.__name__, op="broadcast"):
                # count dword 2 at [rax+4]{1to4}
                m = run(mod, [0x62, 0xF2, 0x6D, 0x1B, 0x46, 0x48, 0x01],
                        {1: OLD, 2: S1}, {0: 0x1000},
                        {0x1004: 2}, k={3: 0xF})
                self.assertEqual(m.xmm[1], packd(
                    [0xE0000000, 0, 0xFFFFFFFF, 0x1FFFFFFF]))
            with self.subTest(mod=mod.__name__, op="alias-source1"):
                # vpsravd xmm2{k3}, xmm2, xmm3
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x46, 0xD3],
                        {2: S1, 3: CNT}, k={3: MASK})
                self.assertEqual(m.xmm[2], packd(
                    [0x80000001, 0, 0xFFFFFFFF, 0]))
            with self.subTest(mod=mod.__name__, op="alias-source2"):
                # vpsravd xmm3{k3}, xmm2, xmm3
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x46, 0xDB],
                        {2: S1, 3: CNT}, k={3: MASK})
                self.assertEqual(m.xmm[3], packd(
                    [0x80000001, 0, 31, 0]))


if __name__ == "__main__":
    unittest.main()
