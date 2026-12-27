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


# vpslld/vpsrld/vpsrad xmm1{k3}, xmm2, xmm3 (+{z} sllw)
CASES = {"vpslld": [0x62, 0xF1, 0x6D, 0x0B, 0xF2, 0xCB],
         "vpslldz": [0x62, 0xF1, 0x6D, 0x8B, 0xF2, 0xCB],
         "vpsrld": [0x62, 0xF1, 0x6D, 0x0B, 0xD2, 0xCB],
         "vpsrad": [0x62, 0xF1, 0x6D, 0x0B, 0xE2, 0xCB]}


def packd(lanes):
    return sum((v & 0xFFFFFFFF) << (32 * i)
               for i, v in enumerate(lanes))


OLD = packd([0xA0000000, 0xA1111111,
             0xA2222222, 0xA3333333])
S1 = packd([0x80000001, 0x80000000,
            0x7FFFFFFF, 0x00000001])
MASK = 0xA


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name.rstrip("z"))
                    self.assertEqual(row.size, len(raw))
                    z = 1 << 16 if name.endswith("z") else 0
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3),
                                      2 | (3 << 8) | z))
            with self.subTest(mod=mod.__name__):
                # W=1 forms are rejected below
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xF2, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vpslld", "m", 16,
                                  2 | (7 << 8) | (1 << 16), 7))
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x09, 0xE2, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpsrad", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256/512-bit, broadcast,
                # V' cleared (source1 xmm18), wrong pp
                # (none/F3/F2), U=0, wrong mm (0F38/0F3A/
                # none), wrong opcode (incl imm8 shift
                # 0x72), W=1, qword opcodes
                # F3/D3/E3, dest above xmm15, count above
                # xmm15.
                for raw in ([0x62, 0xF1, 0x6D, 0x08, 0xF2, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0xD2, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0xE2, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x2B, 0xF2, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4B, 0xF2, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1B, 0xF2, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x03, 0xF2, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0B, 0xF2, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0B, 0xF2, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x0B, 0xF2, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0B, 0xF2, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0xF2, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0xF2, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0xF2, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0x72, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0xF2, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0xD2, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0xE2, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xF3, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xD3, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xE3, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0B, 0xF2, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0B, 0xF2, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native vectors: old a0000000..a3333333,
            # source1 80000001 80000000 7fffffff 1,
            # mask 0xa unless noted.
            cases = [
                ("slld-c3", CASES["vpslld"], 3, MASK,
                 [0xA0000000, 0, 0xA2222222, 8]),
                ("slld-c3-z", CASES["vpslldz"], 3, MASK,
                 [0, 0, 0, 8]),
                ("srld-c3", CASES["vpsrld"], 3, MASK,
                 [0xA0000000, 0x10000000, 0xA2222222, 0]),
                ("srad-c3-full", CASES["vpsrad"], 3, 0xF,
                 [0xF0000000, 0xF0000000, 0x0FFFFFFF, 0]),
                ("srld-c3-full", CASES["vpsrld"], 3, 0xF,
                 [0x10000000, 0x10000000, 0x0FFFFFFF, 0]),
                ("slld-c31", CASES["vpslld"], 31, MASK,
                 [0xA0000000, 0, 0xA2222222, 0x80000000]),
                ("srld-c31", CASES["vpsrld"], 31, MASK,
                 [0xA0000000, 1, 0xA2222222, 0]),
                ("slld-c32", CASES["vpslld"], 32, 0xF, [0] * 4),
                ("slld-c100", CASES["vpslld"], 100, 0xF, [0] * 4),
                ("srld-c32", CASES["vpsrld"], 32, 0xF, [0] * 4),
                ("srad-c32", CASES["vpsrad"], 32, 0xF,
                 [0xFFFFFFFF, 0xFFFFFFFF, 0, 0]),
                ("srad-c31", CASES["vpsrad"], 31, 0xF,
                 [0xFFFFFFFF, 0xFFFFFFFF, 0, 0]),
                ("slld-c0", CASES["vpslld"], 0, 0xF,
                 [0x80000001, 0x80000000, 0x7FFFFFFF, 1]),
                ("slld-mask0", CASES["vpslld"], 3, 0,
                 [0xA0000000, 0xA1111111, 0xA2222222, 0xA3333333]),
                ("slld-mask0-z", CASES["vpslldz"], 3, 0, [0] * 4),
                ("slld-c3-plus-2-32", CASES["vpslld"], 3 + (1 << 32), 0xF, [0] * 4),
                ("slld-c3-hi64", CASES["vpslld"], 3 | (0xFFFFFFFFFFFFFFFF << 64), 0xF,
                 [8, 0, 0xFFFFFFF8, 8]),
            ]
            for name, raw, count, mask, expect in cases:
                with self.subTest(mod=mod.__name__, op=name):
                    m = run(mod, raw, {1: OLD, 2: S1, 3: count}, k={3: mask})
                    self.assertEqual(m.xmm[1], packd(expect))
            with self.subTest(mod=mod.__name__, op="mem-count-k7z"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xF2, 0x48, 0x01],
                        {1: OLD, 2: S1}, {0: 0x1000}, {0x1010: 3}, k={7: MASK})
                self.assertEqual(m.xmm[1], packd([0, 0, 0, 8]))
            with self.subTest(mod=mod.__name__, op="mem-negdisp-sraw"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x09, 0xE2, 0x48, 0xFF],
                        {1: OLD, 2: S1}, {0: 0x1000}, {0x0FF0: 32}, k={1: 0xF})
                self.assertEqual(m.xmm[1], packd(
                    [0xFFFFFFFF, 0xFFFFFFFF, 0, 0]))
            with self.subTest(mod=mod.__name__, op="alias-source1"):
                # dest=xmm2=source1, count xmm3=3
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xF2, 0xD3],
                        {2: S1, 3: 3}, k={3: MASK})
                self.assertEqual(m.xmm[2], packd(
                    [0x80000001, 0, 0x7FFFFFFF, 8]))
            with self.subTest(mod=mod.__name__, op="alias-count"):
                # dest=xmm3=count reg (count 3), source1 xmm2
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xF2, 0xDB],
                        {2: S1, 3: 3}, k={3: MASK})
                self.assertEqual(m.xmm[3], packd([3, 0, 0, 8]))


if __name__ == "__main__":
    unittest.main()
