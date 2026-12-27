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


# vpsubq xmm1{k3}, xmm2, xmm3, plain and {z}
CASES = {"vpsubq": [0x62, 0xF1, 0xED, 0x0B, 0xFB, 0xCB],
         "vpsubqz": [0x62, 0xF1, 0xED, 0x8B, 0xFB, 0xCB]}


def packq(lanes):
    return sum((v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
               for i, v in enumerate(lanes))


OLD = packq([0x1111111111111111, 0x2222222222222222])
S1 = packq([0x0000000000000005, 0xFFFFFFFFFFFFFFFF])
S2 = packq([0x0000000000000007, 0x0000000000000002])
MASK = 0x2
MERGE = packq([0x1111111111111111, 0xFFFFFFFFFFFFFFFD])
ZERO = packq([0, 0xFFFFFFFFFFFFFFFD])
MERGE2 = packq([0xFFFFFFFFFFFFFFFE, 0x2222222222222222])
ZERO2 = packq([0xFFFFFFFFFFFFFFFE, 0])
FULL = packq([0xFFFFFFFFFFFFFFFE, 0xFFFFFFFFFFFFFFFD])
ALIAS1 = packq([0x0000000000000005, 0xFFFFFFFFFFFFFFFD])
ALIAS2 = packq([0x0000000000000007, 0xFFFFFFFFFFFFFFFD])
BCAST = packq([0x1111111111111111, 0xFFFFFFFFFFFFFFF8])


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
                row = dec(mod, [0x62, 0xF1, 0xED, 0x8F, 0xFB, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vpsubq", "m", 16,
                                  2 | (7 << 8) | (1 << 16), 7))
                row = dec(mod, [0x62, 0xF1, 0xED, 0x09, 0xFB, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpsubq", "m", -16, 2 | (1 << 8)))
                # Broadcast {1to2}: b=1,
                # cc bit 17, disp8 x8.
                row = dec(mod, [0x62, 0xF1, 0xED, 0x1B, 0xFB, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vpsubq", "m", 8,
                                  2 | (3 << 8) | (1 << 17), 7))
                row = dec(mod, [0x62, 0xF1, 0xED, 0x19, 0xFB, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpsubq", "m", -8,
                                  2 | (1 << 8) | (1 << 17)))
                # aaa=0 (plain/z), W=0,
                # 256/512-bit, L'L=11,
                # broadcast b=1 register,
                # V' cleared, wrong pp,
                # U=0, wrong mm, wrong
                # opcode (incl. FA vpsubd,
                # F8 vpsubb), dest or
                # source2 above xmm15.
                for raw in ([0x62, 0xF1, 0xED, 0x08, 0xFB, 0xCB],
                            [0x62, 0xF1, 0xED, 0x88, 0xFB, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xFB, 0xCB],
                            [0x62, 0xF1, 0xED, 0x2B, 0xFB, 0xCB],
                            [0x62, 0xF1, 0xED, 0x4B, 0xFB, 0xCB],
                            [0x62, 0xF1, 0xED, 0x6B, 0xFB, 0xCB],
                            [0x62, 0xF1, 0xED, 0x1B, 0xFB, 0xCB],
                            [0x62, 0xF1, 0xED, 0x03, 0xFB, 0xCB],
                            [0x62, 0xF1, 0xEC, 0x0B, 0xFB, 0xCB],
                            [0x62, 0xF1, 0xEE, 0x0B, 0xFB, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x0B, 0xFB, 0xCB],
                            [0x62, 0xF1, 0xE9, 0x0B, 0xFB, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0B, 0xFB, 0xCB],
                            [0x62, 0xF3, 0xED, 0x0B, 0xFB, 0xCB],
                            [0x62, 0xF0, 0xED, 0x0B, 0xFB, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0xFE, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0xFA, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0xF8, 0xCB],
                            [0x62, 0xE1, 0xED, 0x0B, 0xFB, 0xCB],
                            [0x62, 0xB1, 0xED, 0x0B, 0xFB, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native-verified vectors
            # (old 1111..,2222..,
            # source1 5,ffffffffffffffff,
            # source2 7,2, mask 0x2
            # in k3).
            with self.subTest(mod=mod.__name__, op="merge"):
                m = run(mod, CASES["vpsubq"], {1: OLD, 2: S1, 3: S2}, k={3: MASK})
                self.assertEqual(m.xmm[1], MERGE)
            with self.subTest(mod=mod.__name__, op="zero"):
                m = run(mod, CASES["vpsubqz"], {1: OLD, 2: S1, 3: S2}, k={3: MASK})
                self.assertEqual(m.xmm[1], ZERO)
            with self.subTest(mod=mod.__name__, op="merge-mask1"):
                m = run(mod, CASES["vpsubq"], {1: OLD, 2: S1, 3: S2}, k={3: 1})
                self.assertEqual(m.xmm[1], MERGE2)
            with self.subTest(mod=mod.__name__, op="zero-mask1"):
                m = run(mod, CASES["vpsubqz"], {1: OLD, 2: S1, 3: S2}, k={3: 1})
                self.assertEqual(m.xmm[1], ZERO2)
            with self.subTest(mod=mod.__name__, op="mem-k7z"):
                m = run(mod, [0x62, 0xF1, 0xED, 0x8F, 0xFB, 0x48, 0x01],
                        {1: OLD, 2: S1}, {0: 0x1000}, {0x1010: S2}, k={7: 1})
                self.assertEqual(m.xmm[1], ZERO2)
            with self.subTest(mod=mod.__name__, op="mem-negdisp-mask0"):
                m = run(mod, [0x62, 0xF1, 0xED, 0x09, 0xFB, 0x48, 0xFF],
                        {1: OLD, 2: S1}, {0: 0x1000}, {0x0FF0: S2}, k={1: 0})
                self.assertEqual(m.xmm[1], OLD)
            with self.subTest(mod=mod.__name__, op="broadcast"):
                # [rax]{1to2} qword 7
                # replicated to both
                # lanes; only lane1 set.
                m = run(mod, [0x62, 0xF1, 0xED, 0x1B, 0xFB, 0x08],
                        {1: OLD, 2: S1}, {0: 0x1000}, {0x1000: 7}, k={3: MASK})
                self.assertEqual(m.xmm[1], BCAST)
            with self.subTest(mod=mod.__name__, op="broadcast-disp8"):
                # [rax+8]{1to2} disp8=1
                # scaled by 8, qword 2.
                m = run(mod, [0x62, 0xF1, 0xED, 0x1B, 0xFB, 0x48, 0x01],
                        {1: OLD, 2: S1}, {0: 0x1000}, {0x1008: 2}, k={3: MASK})
                self.assertEqual(m.xmm[1], MERGE)
            with self.subTest(mod=mod.__name__, op="alias-source1"):
                m = run(mod, [0x62, 0xF1, 0xED, 0x0B, 0xFB, 0xD3],
                        {2: S1, 3: S2}, k={3: MASK})
                self.assertEqual(m.xmm[2], ALIAS1)
            with self.subTest(mod=mod.__name__, op="alias-source2"):
                m = run(mod, [0x62, 0xF1, 0xED, 0x0B, 0xFB, 0xDB],
                        {2: S1, 3: S2}, k={3: MASK})
                self.assertEqual(m.xmm[3], ALIAS2)
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpsubq"], {1: OLD, 2: S1, 3: S2}, k={3: 0})
                self.assertEqual(m.xmm[1], OLD)
            with self.subTest(mod=mod.__name__, op="mask-zero-z"):
                m = run(mod, CASES["vpsubqz"], {1: OLD, 2: S1, 3: S2}, k={3: 0})
                self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="full"):
                m = run(mod, CASES["vpsubq"], {1: OLD, 2: S1, 3: S2}, k={3: 0x3})
                self.assertEqual(m.xmm[1], FULL)

if __name__ == "__main__":
    unittest.main()
