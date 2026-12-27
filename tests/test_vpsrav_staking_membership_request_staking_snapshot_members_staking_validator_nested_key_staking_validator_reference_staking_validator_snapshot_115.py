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


CASES = {"vpsravd": [0x62, 0xF2, 0x6D, 0x08, 0x46, 0xCB],
         "vpsravq": [0x62, 0xF2, 0xED, 0x08, 0x46, 0xCB]}
MEM = {"vpsravd": [0x62, 0xF2, 0x6D, 0x08, 0x46, 0x48, 0x01],
       "vpsravq": [0x62, 0xF2, 0xED, 0x08, 0x46, 0x48, 0x01]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


DATA_D = pack(32, [-256, 0x40000000, -1, 12345678])
CNT_D = pack(32, [4, 32, 33, 255])
OUT_D = pack(32, [-16, 0, -1, 0])
DATA_Q = pack(64, [-65536, 0x4000000000000000])
CNT_Q = pack(64, [8, 65])
OUT_Q = pack(64, [-256, 0])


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
                    row = dec(mod, MEM[op])
                    self.assertEqual(row.size, 7)
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1),
                                      ("m", 0, None, 1, 16, False), 2))
            with self.subTest(mod=mod.__name__):
                for raw in ([0x62, 0xF2, 0x6D, 0x09, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x88, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x28, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x48, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x00, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x08, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x08, 0x46, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0x46, 0xCB],
                            [0x62, 0xF6, 0x6D, 0x08, 0x46, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x08, 0x46, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x08, 0x46, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpsravd"):
                m = run(mod, CASES["vpsravd"], {2: DATA_D, 3: CNT_D})
                self.assertEqual(m.xmm[1], OUT_D)
                m = run(mod, MEM["vpsravd"], {2: DATA_D},
                        {0: 0x1000}, {0x1010: CNT_D})
                self.assertEqual(m.xmm[1], OUT_D)
            with self.subTest(mod=mod.__name__, op="vpsravq"):
                m = run(mod, CASES["vpsravq"], {2: DATA_Q, 3: CNT_Q})
                self.assertEqual(m.xmm[1], OUT_Q)
                m = run(mod, MEM["vpsravq"], {2: DATA_Q},
                        {0: 0x1000}, {0x1010: CNT_Q})
                self.assertEqual(m.xmm[1], OUT_Q)
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, [0x62, 0xF2, 0x75, 0x08, 0x46, 0xCB],
                        {1: DATA_D, 3: pack(32, [1, 2, 3, 31])})
                self.assertEqual(m.xmm[1],
                                 pack(32, [-128, 0x10000000, -1, 0]))
            with self.subTest(mod=mod.__name__, op="zero-count"):
                m = run(mod, CASES["vpsravd"],
                        {2: DATA_D, 3: 0})
                self.assertEqual(m.xmm[1], DATA_D)

if __name__ == "__main__":
    unittest.main()
