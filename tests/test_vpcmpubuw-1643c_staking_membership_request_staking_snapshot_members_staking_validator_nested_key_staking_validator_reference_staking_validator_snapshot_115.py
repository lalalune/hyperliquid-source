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


# vpcmpub k1{k2}, xmm2, xmm3, pred
# vpcmpuw k3{k4}, xmm5, xmm6, pred
def rawb(pred):
    return [0x62, 0xF3, 0x6D, 0x0A, 0x3E, 0xCB, pred]


def raww(pred):
    return [0x62, 0xF3, 0xD5, 0x0C, 0x3E, 0xDE, pred]


def pack(vals, bits):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(vals))


B1 = pack([0, 255, 1, 128, 127, 5, 5, 251,
           10, 246, 0, 127, 128, 3, 253, 64], 8)
B2 = pack([0, 0, 2, 128, 126, 5, 6, 250,
           9, 247, 1, 127, 129, 3, 252, 64], 8)
W1 = pack([0, 65535, 1, 32768, 32767, 5, 65531, 1000], 16)
W2 = pack([0, 0, 2, 32768, 32766, 6, 65530, 999], 16)
# Native-verified masked results, all predicates.
BEXP = [0xA829, 0x1644, 0xBE6D, 0,
        0x57D6, 0xE9BB, 0x4192, 0xFFFF]
WEXP = [0x08, 0x00, 0x08, 0, 0x52, 0x5A, 0x52, 0x5A]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for pred in range(8):
                with self.subTest(mod=mod.__name__, pred=pred):
                    row = dec(mod, rawb(pred))
                    self.assertEqual(
                        (row.op, row.a, row.b, row.cc, row.size),
                        ("vpcmpub", ("k", 1), ("x", 3),
                         2 | (2 << 8) | (pred << 16), 7))
                    row = dec(mod, raww(pred))
                    self.assertEqual(
                        (row.op, row.a, row.b, row.cc, row.size),
                        ("vpcmpuw", ("k", 3), ("x", 6),
                         5 | (4 << 8) | (pred << 16), 7))
            with self.subTest(mod=mod.__name__):
                # imm8 upper bits ignored natively
                row = dec(mod, rawb(9))
                self.assertEqual(row.cc, 2 | (2 << 8) | (1 << 16))
                row = dec(mod, [0x62, 0xF3, 0x6D, 0x0A,
                                0x3E, 0x48, 0x01, 0x04])
                self.assertEqual((row.op, row.b[0], row.b[4], row.size),
                                 ("vpcmpub", "m", 16, 8))
                row = dec(mod, [0x62, 0xF3, 0xED, 0x09,
                                0x3E, 0x78, 0xFE, 0x06])
                self.assertEqual((row.op, row.a, row.b[4], row.cc),
                                 ("vpcmpuw", ("k", 7), -32,
                                  2 | (1 << 8) | (6 << 16)))
                # aaa=0 unmasked, {z}, 256-bit,
                # 512-bit, broadcast, V' cleared,
                # wrong pp (none/F3/F2), U=0,
                # wrong mm (0F/0F38/none), opcode
                # 3F signed, R cleared, R'
                # cleared, source2 above xmm15.
                for raw in ([0x62, 0xF3, 0x6D, 0x08, 0x3E, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x8A, 0x3E, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x2A, 0x3E, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x4A, 0x3E, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x1A, 0x3E, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x02, 0x3E, 0xCB, 0],
                            [0x62, 0xF3, 0x6C, 0x0A, 0x3E, 0xCB, 0],
                            [0x62, 0xF3, 0x6E, 0x0A, 0x3E, 0xCB, 0],
                            [0x62, 0xF3, 0x6F, 0x0A, 0x3E, 0xCB, 0],
                            [0x62, 0xF3, 0x68, 0x0A, 0x3E, 0xCB, 0],
                            [0x62, 0xF1, 0x6D, 0x0A, 0x3E, 0xCB, 0],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x3E, 0xCB, 0],
                            [0x62, 0xF0, 0x6D, 0x0A, 0x3E, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x3F, 0xCB, 0],
                            [0x62, 0x73, 0x6D, 0x0A, 0x3E, 0xCB, 0],
                            [0x62, 0xE3, 0x6D, 0x0A, 0x3E, 0xCB, 0],
                            [0x62, 0xB3, 0x6D, 0x0A, 0x3E, 0xCB, 0]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for pred in range(8):
                with self.subTest(mod=mod.__name__, op="b", pred=pred):
                    m = run(mod, rawb(pred), {2: B1, 3: B2},
                            k={1: 0xFFFF, 2: 0xFFFF})
                    self.assertEqual(m.k[1], BEXP[pred])
                with self.subTest(mod=mod.__name__, op="w", pred=pred):
                    m = run(mod, raww(pred), {5: W1, 6: W2},
                            k={3: 0xFF, 4: 0x5A})
                    self.assertEqual(m.k[3], WEXP[pred])
            with self.subTest(mod=mod.__name__, op="imm9"):
                m = run(mod, rawb(9), {2: B1, 3: B2},
                        k={1: 0xFFFF, 2: 0xFFFF})
                self.assertEqual(m.k[1], BEXP[1])
            with self.subTest(mod=mod.__name__, op="mem-b"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x0A, 0x3E,
                              0x48, 0x01, 0x04],
                        {2: B1}, {0: 0x1000}, {0x1010: B2},
                        k={1: 0xFFFF, 2: 0xFFFF})
                self.assertEqual(m.k[1], BEXP[4])
            with self.subTest(mod=mod.__name__, op="mem-w"):
                m = run(mod, [0x62, 0xF3, 0xED, 0x09, 0x3E,
                              0x78, 0xFE, 0x06],
                        {2: W1}, {0: 0x1000}, {0x0FE0: W2},
                        k={7: 0xFF, 1: 0xFF})
                self.assertEqual(m.k[7], 0xD2)
            with self.subTest(mod=mod.__name__, op="alias-mask"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x0A, 0x3E,
                              0xD3, 0x07],
                        {2: B1, 3: B2}, k={2: 0x5A3C})
                self.assertEqual(m.k[2], 0x5A3C)
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, rawb(7), {2: B1, 3: B2},
                        k={1: 0xFFFF, 2: 0})
                self.assertEqual(m.k[1], 0)


if __name__ == "__main__":
    unittest.main()
