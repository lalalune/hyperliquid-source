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


def run(mod, raw, xmm, regs=None, mem=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


CASES = {"vpternlogd": [0x62, 0xF3, 0x6D, 0x08, 0x25, 0xCB, 0x96],
         "vpternlogq": [0x62, 0xF3, 0xED, 0x08, 0x25, 0xCB, 0xCA]}
SRC_A = [0xFF00FF00, 0x12345678, 0xAAAAAAAA, 0xF0F0F0F0]
SRC_B = [0x33333333, 0x0F0F0F0F, 0xF0F0F0F0, 0xCCCCCCCC]
SRC_C = [0x55555555, 0xFF00FF00, 0xCCCCCCCC, 0xAAAAAAAA]


def pack(bits, lanes):
    return sum(v << (bits * i) for i, v in enumerate(lanes))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3), 2 | (raw[-1] << 8)))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF3, 0x6D, 0x08, 0x25, 0x48, 0x01, 0xCA])
                self.assertEqual((row.b[0], row.b[4], row.cc),
                                 ("m", 16, 2 | (0xCA << 8)))
                for raw in ([0x62, 0xF3, 0x6D, 0x09, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x88, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x18, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x28, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x00, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6C, 0x08, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6E, 0x08, 0x25, 0xCB, 0x96],
                            [0x62, 0xF2, 0x6D, 0x08, 0x25, 0xCB, 0x96],
                            [0x62, 0xF1, 0x6D, 0x08, 0x25, 0xCB, 0x96],
                            [0x62, 0xE3, 0x6D, 0x08, 0x25, 0xCB, 0x96],
                            [0x62, 0xB3, 0x6D, 0x08, 0x25, 0xCB, 0x96]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpternlogd-96"):
                m = run(mod, CASES["vpternlogd"],
                        {1: pack(32, SRC_A), 2: pack(32, SRC_B),
                         3: pack(32, SRC_C)})
                self.assertEqual(m.xmm[1], pack(32, [0x99669966, 0xE23BA677,
                                                     0x96969696, 0x96969696]))
            with self.subTest(mod=mod.__name__, op="vpternlogq-ca"):
                m = run(mod, CASES["vpternlogq"],
                        {1: pack(32, SRC_A), 2: pack(32, SRC_B),
                         3: pack(32, SRC_C)})
                self.assertEqual(m.xmm[1],
                                 pack(64, [0xEF04AF0833553355,
                                           0xCACACACAE4E4E4E4]))
            with self.subTest(mod=mod.__name__, op="truth-table-5a"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x08, 0x25, 0xCB, 0x5A],
                        {1: pack(32, [0xF0F0F0F0] * 4),
                         2: pack(32, [0xCCCCCCCC] * 4),
                         3: pack(32, [0xAAAAAAAA] * 4)})
                self.assertEqual(m.xmm[1], pack(32, [0x5A5A5A5A] * 4))
            with self.subTest(mod=mod.__name__, op="mem-src-c"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x08, 0x25, 0x48, 0x01, 0xCA],
                        {1: pack(32, SRC_A), 2: pack(32, SRC_B)},
                        {0: 0x1000},
                        {0x1010: pack(32, SRC_C)})
                self.assertEqual(m.xmm[1], pack(32, [0x33553355, 0xEF04AF08,
                                                     0xE4E4E4E4, 0xCACACACA]))
            with self.subTest(mod=mod.__name__, op="alias-src-c"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x08, 0x25, 0xC9, 0xAA],
                        {1: pack(32, SRC_A), 2: pack(32, SRC_B)})
                self.assertEqual(m.xmm[1], pack(32, SRC_A))
            with self.subTest(mod=mod.__name__, op="alias-src-b"):
                m = run(mod, [0x62, 0xF3, 0x75, 0x08, 0x25, 0xCB, 0x96],
                        {1: pack(32, SRC_A), 3: pack(32, SRC_C)})
                self.assertEqual(m.xmm[1], pack(32, SRC_C))


if __name__ == "__main__":
    unittest.main()
