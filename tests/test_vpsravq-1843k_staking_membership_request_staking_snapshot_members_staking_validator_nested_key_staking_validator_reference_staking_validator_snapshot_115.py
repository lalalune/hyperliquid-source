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


# vpsravq xmm1{k3}, xmm2, xmm3 (+{z})
CASES = {"vpsravq": [0x62, 0xF2, 0xED, 0x0B, 0x46, 0xCB],
         "vpsravqz": [0x62, 0xF2, 0xED, 0x8B, 0x46, 0xCB]}


def packq(lanes):
    return sum((v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
               for i, v in enumerate(lanes))


OLD = packq([0xA000000000000000, 0xA111111111111111])
S1 = packq([0x8000000000000001, 0x7FFFFFFFFFFFFFFF])
CNT = packq([0, 1])
CNT2 = packq([63, 64])
CNT3 = packq([65, 0xFFFFFFFFFFFFFFFF])
CNT4 = packq([32, 63])
MASK = 0x1


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, "vpsravq")
                    self.assertEqual(row.size, len(raw))
                    z = 1 << 16 if name.endswith("z") else 0
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3),
                                      2 | (3 << 8) | z))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0xED, 0x8F, 0x46, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vpsravq", "m", 16,
                                  2 | (7 << 8) | (1 << 16), 7))
                row = dec(mod, [0x62, 0xF2, 0xED, 0x09, 0x46, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpsravq", "m", -16, 2 | (1 << 8)))
                # broadcast m64 count, disp8 x8
                row = dec(mod, [0x62, 0xF2, 0xED, 0x1B, 0x46, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpsravq", "m", 8,
                                  2 | (3 << 8) | (1 << 17)))
                row = dec(mod, [0x62, 0x52, 0x8D, 0x0B, 0x46, 0xFD])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 15), ("x", 13), 14 | (3 << 8)))
                # aaa=0 unmasked (+{z}), 256/512-bit,
                # broadcast b=1 register form, V'
                # cleared (source1 above xmm15),
                # wrong pp (none/F3/F2), U=0, W=0
                # (vpsravd), wrong mm (0F/0F3A/none),
                # wrong opcode (45 vpsrlvq/47),
                # R' cleared (dest above xmm15),
                # X cleared (source2 above xmm15).
                for raw in ([0x62, 0xF2, 0xED, 0x08, 0x46, 0xCB],
                            [0x62, 0xF2, 0xED, 0x88, 0x46, 0xCB],
                            [0x62, 0xF2, 0xED, 0x2B, 0x46, 0xCB],
                            [0x62, 0xF2, 0xED, 0x4B, 0x46, 0xCB],
                            [0x62, 0xF2, 0xED, 0x1B, 0x46, 0xCB],
                            [0x62, 0xF2, 0xED, 0x03, 0x46, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x0B, 0x46, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x0B, 0x46, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x0B, 0x46, 0xCB],
                            [0x62, 0xF2, 0xE9, 0x0B, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x46, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0x46, 0xCB],
                            [0x62, 0xF3, 0xED, 0x0B, 0x46, 0xCB],
                            [0x62, 0xF0, 0xED, 0x0B, 0x46, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0B, 0x45, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0B, 0x47, 0xCB],
                            [0x62, 0xE2, 0xED, 0x0B, 0x46, 0xCB],
                            [0x62, 0xB2, 0xED, 0x0B, 0x46, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native vectors: old
            # a000000000000000 a111111111111111,
            # source1 8000000000000001
            # 7fffffffffffffff, counts 0 1
            # unless noted, mask 0x1 unless noted.
            cases = [
                ("cnt", CASES["vpsravq"], MASK, CNT,
                 [0x8000000000000001, 0xA111111111111111]),
                ("cnt-z", CASES["vpsravqz"], MASK, CNT,
                 [0x8000000000000001, 0]),
                ("cnt-full", CASES["vpsravq"], 0x3, CNT,
                 [0x8000000000000001, 0x3FFFFFFFFFFFFFFF]),
                ("cnt2", CASES["vpsravq"], 0x3, CNT2,
                 [0xFFFFFFFFFFFFFFFF, 0]),
                ("cnt3", CASES["vpsravq"], 0x3, CNT3,
                 [0xFFFFFFFFFFFFFFFF, 0]),
                ("cnt4", CASES["vpsravq"], 0x3, CNT4,
                 [0xFFFFFFFF80000000, 0]),
                ("cnt-mask0", CASES["vpsravq"], 0, CNT,
                 [0xA000000000000000, 0xA111111111111111]),
                ("cnt-mask0-z", CASES["vpsravqz"], 0, CNT,
                 [0, 0]),
                ("cnt-mask2", CASES["vpsravq"], 0x2, CNT,
                 [0xA000000000000000, 0x3FFFFFFFFFFFFFFF]),
                ("cnt-mask2-z", CASES["vpsravqz"], 0x2, CNT,
                 [0, 0x3FFFFFFFFFFFFFFF]),
                ("cnt-mask-ffff", CASES["vpsravq"], 0xFFFF, CNT,
                 [0x8000000000000001, 0x3FFFFFFFFFFFFFFF]),
            ]
            for name, raw, mask, cnt, expect in cases:
                with self.subTest(mod=mod.__name__, op=name):
                    m = run(mod, raw, {1: OLD, 2: S1, 3: cnt},
                            k={3: mask})
                    self.assertEqual(m.xmm[1], packq(expect))
            with self.subTest(mod=mod.__name__, op="mem-k7z"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x8F, 0x46, 0x48, 0x01],
                        {1: OLD, 2: S1}, {0: 0x1000},
                        {0x1010: CNT}, k={7: MASK})
                self.assertEqual(m.xmm[1], packq(
                    [0x8000000000000001, 0]))
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x09, 0x46, 0x48, 0xFF],
                        {1: OLD, 2: S1}, {0: 0x1000},
                        {0x0FF0: CNT}, k={1: MASK})
                self.assertEqual(m.xmm[1], packq(
                    [0x8000000000000001, 0xA111111111111111]))
            with self.subTest(mod=mod.__name__, op="broadcast"):
                # count qword 2 at [rax+8]{1to2}
                m = run(mod, [0x62, 0xF2, 0xED, 0x1B, 0x46, 0x48, 0x01],
                        {1: OLD, 2: S1}, {0: 0x1000},
                        {0x1008: 2}, k={3: 0x3})
                self.assertEqual(m.xmm[1], packq(
                    [0xE000000000000000, 0x1FFFFFFFFFFFFFFF]))
            with self.subTest(mod=mod.__name__, op="broadcast64"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x1B, 0x46, 0x48, 0x01],
                        {1: OLD, 2: S1}, {0: 0x1000},
                        {0x1008: 64}, k={3: 0x3})
                self.assertEqual(m.xmm[1], packq(
                    [0xFFFFFFFFFFFFFFFF, 0]))
            with self.subTest(mod=mod.__name__, op="alias-source1"):
                # vpsravq xmm2{k3}, xmm2, xmm3
                m = run(mod, [0x62, 0xF2, 0xED, 0x0B, 0x46, 0xD3],
                        {2: S1, 3: CNT}, k={3: MASK})
                self.assertEqual(m.xmm[2], packq(
                    [0x8000000000000001, 0x7FFFFFFFFFFFFFFF]))
            with self.subTest(mod=mod.__name__, op="alias-source2"):
                # vpsravq xmm3{k3}, xmm2, xmm3
                m = run(mod, [0x62, 0xF2, 0xED, 0x0B, 0x46, 0xDB],
                        {2: S1, 3: CNT}, k={3: MASK})
                self.assertEqual(m.xmm[3], packq(
                    [0x8000000000000001, 1]))


if __name__ == "__main__":
    unittest.main()
