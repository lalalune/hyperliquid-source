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


CASES = {"vpermb": [0x62, 0xF2, 0x6D, 0x08, 0x8D, 0xCB],
         "vpermw": [0x62, 0xF2, 0xED, 0x08, 0x8D, 0xCB]}

IDX_B = [0xF1, 0x20, 0x3F, 0x04, 0x85, 0x16, 0x27, 0x38,
         0x49, 0x5A, 0x6B, 0x7C, 0x8D, 0x9E, 0xAF, 0xC0]
DATA_B = [0x10 + i for i in range(16)]
OUT_B = [0x11, 0x10, 0x1F, 0x14, 0x15, 0x16, 0x17, 0x18,
         0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x10]
IDX_W = [0xFFF9, 0x0002, 0x8003, 0x1234,
         0x0005, 0xFFF6, 0x0007, 0x0000]
DATA_W = [0x1000 + i for i in range(8)]
OUT_W = [0x1001, 0x1002, 0x1003, 0x1004,
         0x1005, 0x1006, 0x1007, 0x1000]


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
                                     (("x", 1), ("x", 3), 2))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x8D, 0x48, 0x01])
                self.assertEqual((row.b[0], row.b[4]), ("m", 16))
                row = dec(mod, [0x62, 0xF2, 0xED, 0x08, 0x8D, 0x48, 0x02])
                self.assertEqual((row.b[0], row.b[4]), ("m", 32))
                for raw in ([0x62, 0xF2, 0x6D, 0x09, 0x8D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x28, 0x8D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x8D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x00, 0x8D, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x08, 0x8D, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0x8D, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x08, 0x8D, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x08, 0x8D, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpermb"):
                m = run(mod, CASES["vpermb"],
                        {2: pack(8, IDX_B), 3: pack(8, DATA_B)})
                self.assertEqual(m.xmm[1], pack(8, OUT_B))
                m = run(mod, CASES["vpermb"],
                        {2: pack(8, list(range(15, -1, -1))),
                         3: pack(8, DATA_B)})
                self.assertEqual(m.xmm[1],
                                 pack(8, list(range(0x1F, 0x0F, -1))))
            with self.subTest(mod=mod.__name__, op="vpermw"):
                m = run(mod, CASES["vpermw"],
                        {2: pack(16, IDX_W), 3: pack(16, DATA_W)})
                self.assertEqual(m.xmm[1], pack(16, OUT_W))
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x8D, 0x48, 0x01],
                        {2: pack(8, IDX_B)}, {0: 0x1000},
                        {0x1010: pack(8, DATA_B)})
                self.assertEqual(m.xmm[1], pack(8, OUT_B))
                m = run(mod, [0x62, 0xF2, 0xED, 0x08, 0x8D, 0x48, 0x02],
                        {2: pack(16, IDX_W)}, {0: 0x1000},
                        {0x1020: pack(16, DATA_W)})
                self.assertEqual(m.xmm[1], pack(16, OUT_W))
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x8D, 0xC9],
                        {1: pack(8, DATA_B), 2: pack(8, IDX_B)})
                self.assertEqual(m.xmm[1], pack(8, OUT_B))


if __name__ == "__main__":
    unittest.main()
