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


# valignd xmm1{k3}, xmm2, xmm3, imm
# valignq xmm4{k5}{z}, xmm6, xmm7, imm
def rawd(imm):
    return [0x62, 0xF3, 0x6D, 0x0B, 0x03, 0xCB, imm]


def rawq(imm):
    return [0x62, 0xF3, 0xCD, 0x8D, 0x03, 0xE7, imm]


def pack(vals, bits):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(vals))


D1 = pack([10, 11, 12, 13], 32)
D2 = pack([20, 21, 22, 23], 32)
OLD = pack([100, 101, 102, 103], 32)
Q1 = pack([2000, 2001], 64)
Q2 = pack([3000, 3001], 64)
OLDQ = pack([4000, 4001], 64)
# Native-verified align results, all shifts.
DEXP = [pack(v, 32) for v in ([20, 21, 22, 23],
                              [21, 22, 23, 10],
                              [22, 23, 10, 11],
                              [23, 10, 11, 12])]
QEXP = [pack(v, 64) for v in ([3000, 3001], [3001, 2000])]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for imm in range(8):
                with self.subTest(mod=mod.__name__, imm=imm):
                    row = dec(mod, rawd(imm))
                    self.assertEqual(
                        (row.op, row.a, row.b, row.cc, row.size),
                        ("valignd", ("x", 1), ("x", 3),
                         2 | (3 << 8) | ((imm & 3) << 20), 7))
                    row = dec(mod, rawq(imm))
                    self.assertEqual(
                        (row.op, row.a, row.b, row.cc, row.size),
                        ("valignq", ("x", 4), ("x", 7),
                         6 | (5 << 8) | (1 << 16)
                         | ((imm & 1) << 20), 7))
            with self.subTest(mod=mod.__name__):
                # imm8 upper bits ignored natively
                row = dec(mod, rawd(255))
                self.assertEqual(row.cc,
                                 2 | (3 << 8) | (3 << 20))
                row = dec(mod, rawd(6))
                self.assertEqual(row.cc,
                                 2 | (3 << 8) | (2 << 20))
                # dest xmm9 via cleared EVEX.R
                row = dec(mod, [0x62, 0x73, 0x6D, 0x0B,
                                0x03, 0xCB, 0x01])
                self.assertEqual(row.a, ("x", 9))
                row = dec(mod, [0x62, 0xF3, 0x6D, 0x8F,
                                0x03, 0x48, 0x01, 0x02])
                self.assertEqual((row.op, row.b[0], row.b[4],
                                  row.size, row.cc),
                                 ("valignd", "m", 16, 8,
                                  2 | (7 << 8) | (1 << 16)
                                  | (2 << 20)))
                row = dec(mod, [0x62, 0xF3, 0xED, 0x0A,
                                0x03, 0x48, 0xFE, 0x03])
                self.assertEqual((row.op, row.a, row.b[4],
                                  row.cc),
                                 ("valignq", ("x", 1), -32,
                                  2 | (2 << 8) | (1 << 20)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared, wrong pp
                # (none/F3/F2), U=0, wrong mm
                # (0F/0F38/none), wrong opcode,
                # R' cleared (dest above xmm15),
                # source2 above xmm15.
                for raw in ([0x62, 0xF3, 0x6D, 0x08, 0x03, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x2B, 0x03, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x4B, 0x03, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x1B, 0x03, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x03, 0x03, 0xCB, 0],
                            [0x62, 0xF3, 0x6C, 0x0B, 0x03, 0xCB, 0],
                            [0x62, 0xF3, 0x6E, 0x0B, 0x03, 0xCB, 0],
                            [0x62, 0xF3, 0x6F, 0x0B, 0x03, 0xCB, 0],
                            [0x62, 0xF3, 0x69, 0x0B, 0x03, 0xCB, 0],
                            [0x62, 0xF1, 0x6D, 0x0B, 0x03, 0xCB, 0],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x03, 0xCB, 0],
                            [0x62, 0xF0, 0x6D, 0x0B, 0x03, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x04, 0xCB, 0],
                            [0x62, 0xE3, 0x6D, 0x0B, 0x03, 0xCB, 0],
                            [0x62, 0xB3, 0x6D, 0x0B, 0x03, 0xCB, 0]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for imm in range(4):
                with self.subTest(mod=mod.__name__, op="d",
                                  imm=imm):
                    m = run(mod, rawd(imm),
                            {1: OLD, 2: D1, 3: D2}, k={3: 0xF})
                    self.assertEqual(m.xmm[1], DEXP[imm])
            for imm in range(2):
                with self.subTest(mod=mod.__name__, op="q",
                                  imm=imm):
                    m = run(mod, rawq(imm),
                            {4: OLDQ, 6: Q1, 7: Q2}, k={5: 3})
                    self.assertEqual(m.xmm[4], QEXP[imm])
            with self.subTest(mod=mod.__name__, op="imm255"):
                m = run(mod, rawd(255), {1: OLD, 2: D1, 3: D2},
                        k={3: 0xF})
                self.assertEqual(m.xmm[1], DEXP[3])
            with self.subTest(mod=mod.__name__, op="merge"):
                m = run(mod, rawd(1), {1: OLD, 2: D1, 3: D2},
                        k={3: 0xA})
                self.assertEqual(m.xmm[1],
                                 pack([100, 22, 102, 10], 32))
            with self.subTest(mod=mod.__name__, op="zero"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x8B, 0x03,
                              0xCB, 0x01],
                        {1: OLD, 2: D1, 3: D2}, k={3: 0xA})
                self.assertEqual(m.xmm[1],
                                 pack([0, 22, 0, 10], 32))
            with self.subTest(mod=mod.__name__, op="mask0"):
                m = run(mod, rawd(1), {1: OLD, 2: D1, 3: D2},
                        k={3: 0})
                self.assertEqual(m.xmm[1], OLD)
                m = run(mod, [0x62, 0xF3, 0x6D, 0x8B, 0x03,
                              0xCB, 0x01],
                        {1: OLD, 2: D1, 3: D2}, k={3: 0})
                self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="q-merge"):
                m = run(mod, [0x62, 0xF3, 0xCD, 0x0D, 0x03,
                              0xE7, 0x01],
                        {4: OLDQ, 6: Q1, 7: Q2}, k={5: 2})
                self.assertEqual(m.xmm[4],
                                 pack([4000, 2000], 64))
            with self.subTest(mod=mod.__name__, op="q-zero"):
                m = run(mod, rawq(1), {4: OLDQ, 6: Q1, 7: Q2},
                        k={5: 2})
                self.assertEqual(m.xmm[4], pack([0, 2000], 64))
            with self.subTest(mod=mod.__name__, op="mem-d"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x8F, 0x03,
                              0x48, 0x01, 0x02],
                        {1: OLD, 2: D1}, {0: 0x1000},
                        {0x1010: D2}, k={7: 0xA})
                self.assertEqual(m.xmm[1],
                                 pack([0, 23, 0, 11], 32))
            with self.subTest(mod=mod.__name__, op="mem-q"):
                m = run(mod, [0x62, 0xF3, 0xED, 0x0A, 0x03,
                              0x48, 0xFE, 0x03],
                        {1: OLDQ, 2: Q1}, {0: 0x1000},
                        {0x0FE0: Q2}, k={2: 3})
                self.assertEqual(m.xmm[1], QEXP[1])
            with self.subTest(mod=mod.__name__, op="alias-src1"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x0B, 0x03,
                              0xD3, 0x01],
                        {2: D1, 3: D2}, k={3: 0xF})
                self.assertEqual(m.xmm[2], DEXP[1])


if __name__ == "__main__":
    unittest.main()
