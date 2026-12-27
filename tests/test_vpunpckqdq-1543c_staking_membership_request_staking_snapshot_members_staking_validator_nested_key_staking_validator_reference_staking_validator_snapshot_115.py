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


# vpunpcklqdq/vpunpckhqdq xmm1{k3}, xmm2, xmm3 and {z} forms
CASES = {"vpunpcklqdq": [0x62, 0xF1, 0xED, 0x0B, 0x6C, 0xCB],
         "vpunpcklqdqz": [0x62, 0xF1, 0xED, 0x8B, 0x6C, 0xCB],
         "vpunpckhqdq": [0x62, 0xF1, 0xED, 0x0B, 0x6D, 0xCB],
         "vpunpckhqdqz": [0x62, 0xF1, 0xED, 0x8B, 0x6D, 0xCB]}


def pack(lanes):
    return sum((v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
               for i, v in enumerate(lanes))


OLD = pack([0xA0, 0xA1])
SRC1 = pack([0x2222222222222222, 0x1111111111111111])
SRC2 = pack([0x4444444444444444, 0x3333333333333333])
S1LO, S1HI = 0x2222222222222222, 0x1111111111111111
S2LO, S2HI = 0x4444444444444444, 0x3333333333333333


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
                row = dec(mod, [0x62, 0xF1, 0xED, 0x8F, 0x6C, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vpunpcklqdq", "m", 16,
                                  2 | (7 << 8) | (1 << 16), 7))
                row = dec(mod, [0x62, 0xF1, 0xED, 0x09, 0x6D, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpunpckhqdq", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared, wrong pp
                # (F3, F2, none), U=0, wrong mm
                # (none, 0F38, 0F3A), wrong opcode,
                # W=0, dest above xmm15 (R'
                # cleared), source2 above xmm15
                # (X cleared).
                for raw in ([0x62, 0xF1, 0xED, 0x08, 0x6C, 0xCB],
                            [0x62, 0xF1, 0xED, 0x2B, 0x6C, 0xCB],
                            [0x62, 0xF1, 0xED, 0x4B, 0x6C, 0xCB],
                            [0x62, 0xF1, 0xED, 0x1B, 0x6C, 0xCB],
                            [0x62, 0xF1, 0xED, 0x03, 0x6C, 0xCB],
                            [0x62, 0xF1, 0xEE, 0x0B, 0x6C, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x0B, 0x6C, 0xCB],
                            [0x62, 0xF1, 0xEC, 0x0B, 0x6C, 0xCB],
                            [0x62, 0xF1, 0xE9, 0x0B, 0x6C, 0xCB],
                            [0x62, 0xF0, 0xED, 0x0B, 0x6C, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0B, 0x6C, 0xCB],
                            [0x62, 0xF3, 0xED, 0x0B, 0x6C, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0x6C, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0x6D, 0xCB],
                            [0x62, 0xE1, 0xED, 0x0B, 0x6C, 0xCB],
                            [0x62, 0xB1, 0xED, 0x0B, 0x6C, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native-verified vectors: source1
            # qwords 2222..,1111.. (low,high),
            # source2 4444..,3333.., old a0,a1.
            # Mask is per qword: bit0 low
            # result, bit1 high result.
            with self.subTest(mod=mod.__name__, op="lo-merge1"):
                m = run(mod, CASES["vpunpcklqdq"], {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0x1})
                self.assertEqual(m.xmm[1], pack([S1LO, 0xA1]))
            with self.subTest(mod=mod.__name__, op="lo-merge2"):
                m = run(mod, CASES["vpunpcklqdq"], {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0x2})
                self.assertEqual(m.xmm[1], pack([0xA0, S2LO]))
            with self.subTest(mod=mod.__name__, op="lo-full"):
                m = run(mod, CASES["vpunpcklqdq"], {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0x3})
                self.assertEqual(m.xmm[1], pack([S1LO, S2LO]))
            with self.subTest(mod=mod.__name__, op="lo-zero1"):
                m = run(mod, CASES["vpunpcklqdqz"], {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0x1})
                self.assertEqual(m.xmm[1], pack([S1LO, 0]))
            with self.subTest(mod=mod.__name__, op="hi-merge1"):
                m = run(mod, CASES["vpunpckhqdq"], {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0x1})
                self.assertEqual(m.xmm[1], pack([S1HI, 0xA1]))
            with self.subTest(mod=mod.__name__, op="hi-merge2"):
                m = run(mod, CASES["vpunpckhqdq"], {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0x2})
                self.assertEqual(m.xmm[1], pack([0xA0, S2HI]))
            with self.subTest(mod=mod.__name__, op="hi-full"):
                m = run(mod, CASES["vpunpckhqdq"], {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0x3})
                self.assertEqual(m.xmm[1], pack([S1HI, S2HI]))
            with self.subTest(mod=mod.__name__, op="hi-zero2"):
                m = run(mod, CASES["vpunpckhqdqz"], {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0x2})
                self.assertEqual(m.xmm[1], pack([0, S2HI]))
            with self.subTest(mod=mod.__name__, op="mask-high-bits-ignored"):
                m = run(mod, CASES["vpunpcklqdq"], {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0xFD})
                self.assertEqual(m.xmm[1], pack([S1LO, 0xA1]))
            with self.subTest(mod=mod.__name__, op="mem-lo-z-k7"):
                m = run(mod, [0x62, 0xF1, 0xED, 0x8F, 0x6C, 0x48, 0x01],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x1010: SRC2}, k={7: 0x1})
                self.assertEqual(m.xmm[1], pack([S1LO, 0]))
            with self.subTest(mod=mod.__name__, op="mem-hi-negdisp"):
                m = run(mod, [0x62, 0xF1, 0xED, 0x09, 0x6D, 0x48, 0xFF],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x0FF0: SRC2}, k={1: 0x3})
                self.assertEqual(m.xmm[1], pack([S1HI, S2HI]))
            with self.subTest(mod=mod.__name__, op="alias-source1"):
                m = run(mod, [0x62, 0xF1, 0xED, 0x0B, 0x6C, 0xD3],
                        {2: SRC1, 3: SRC2}, k={3: 0x1})
                self.assertEqual(m.xmm[2], pack([S1LO, S1HI]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpunpcklqdq"], {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0})
                self.assertEqual(m.xmm[1], OLD)
            with self.subTest(mod=mod.__name__, op="mask-zero-z"):
                m = run(mod, CASES["vpunpckhqdqz"], {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0})
                self.assertEqual(m.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()
