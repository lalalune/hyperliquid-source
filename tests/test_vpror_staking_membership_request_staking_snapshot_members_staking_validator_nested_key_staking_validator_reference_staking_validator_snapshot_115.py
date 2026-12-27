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


CASES = {"vprord": [0x62, 0xF1, 0x75, 0x08, 0x72, 0xC2, 0x03],
         "vprorq": [0x62, 0xF1, 0xF5, 0x08, 0x72, 0xC2, 0x09],
         "vprorvd": [0x62, 0xF2, 0x6D, 0x08, 0x14, 0xCB],
         "vprorvq": [0x62, 0xF2, 0xED, 0x08, 0x14, 0xCB]}
SRC = [0x80000001, 0x12345678, 0x00000002, 0xDEADBEEF]
SRCQ = [0x8000000000000001, 0x0123456789ABCDEF]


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
                    if op in ("vprord", "vprorq"):
                        self.assertEqual((row.a, row.b),
                                         (("x", 1), ("x", 2)))
                        self.assertEqual(row.cc,
                                         3 if op == "vprord" else 9)
                    else:
                        self.assertEqual((row.a, row.b, row.cc),
                                         (("x", 1), ("x", 3), 2))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF1, 0x75, 0x08, 0x72, 0x40, 0x01, 0x03])
                self.assertEqual((row.a, row.b[0], row.b[4], row.cc),
                                 (("x", 1), "m", 16, 3))
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x14, 0x48, 0x01])
                self.assertEqual((row.b[0], row.b[4], row.cc), ("m", 16, 2))
                for raw in ([0x62, 0xF1, 0x75, 0x09, 0x72, 0xC2, 0x03],
                            [0x62, 0xF2, 0x6D, 0x09, 0x14, 0xCB],
                            [0x62, 0xF1, 0x75, 0x88, 0x72, 0xC2, 0x03],
                            [0x62, 0xF1, 0x75, 0x18, 0x72, 0xC2, 0x03],
                            [0x62, 0xF1, 0x75, 0x28, 0x72, 0xC2, 0x03],
                            [0x62, 0xF1, 0x75, 0x00, 0x72, 0xC2, 0x03],
                            [0x62, 0xF2, 0x6D, 0x00, 0x14, 0xCB],
                            [0x62, 0xF1, 0x74, 0x08, 0x72, 0xC2, 0x03],
                            [0x62, 0xF1, 0x76, 0x08, 0x72, 0xC2, 0x03],
                            [0x62, 0xF1, 0x71, 0x08, 0x72, 0xC2, 0x03],
                            [0x62, 0xF2, 0x75, 0x08, 0x72, 0xC2, 0x03],
                            [0x62, 0xF3, 0x75, 0x08, 0x72, 0xC2, 0x03],
                            [0x62, 0xF1, 0x6D, 0x08, 0x14, 0xCB],
                            [0x62, 0xF1, 0x75, 0x08, 0x72, 0xCA, 0x03],
                            [0x62, 0x71, 0x75, 0x08, 0x72, 0xC2, 0x03],
                            [0x62, 0xE1, 0x75, 0x08, 0x72, 0xC2, 0x03],
                            [0x62, 0xB1, 0x75, 0x08, 0x72, 0xC2, 0x03],
                            [0x62, 0xE2, 0x6D, 0x08, 0x14, 0xCB],
                            [0x62, 0x62, 0x6D, 0x08, 0x14, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x08, 0x14, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vprord-imm1"):
                m = run(mod, [0x62, 0xF1, 0x75, 0x08, 0x72, 0xC2, 0x01],
                        {2: pack(32, SRC)})
                self.assertEqual(m.xmm[1], pack(32, [0xC0000000, 0x091A2B3C,
                                                     0x00000001, 0xEF56DF77]))
            with self.subTest(mod=mod.__name__, op="vprord-imm33"):
                m = run(mod, [0x62, 0xF1, 0x75, 0x08, 0x72, 0xC2, 0x21],
                        {2: pack(32, SRC)})
                self.assertEqual(m.xmm[1], pack(32, [0xC0000000, 0x091A2B3C,
                                                     0x00000001, 0xEF56DF77]))
            with self.subTest(mod=mod.__name__, op="vprorvd"):
                m = run(mod, CASES["vprorvd"],
                        {2: pack(32, SRC), 3: pack(32, [1, 32, 33, 255])})
                self.assertEqual(m.xmm[1], pack(32, [0xC0000000, 0x12345678,
                                                     0x00000001, 0xBD5B7DDF]))
            with self.subTest(mod=mod.__name__, op="vprorq-imm65"):
                m = run(mod, [0x62, 0xF1, 0xF5, 0x08, 0x72, 0xC2, 0x41],
                        {2: pack(64, SRCQ)})
                self.assertEqual(m.xmm[1], pack(64, [0xC000000000000000,
                                                     0x8091A2B3C4D5E6F7]))
            with self.subTest(mod=mod.__name__, op="vprorvq"):
                m = run(mod, CASES["vprorvq"],
                        {2: pack(64, SRCQ), 3: pack(64, [1, 65])})
                self.assertEqual(m.xmm[1], pack(64, [0xC000000000000000,
                                                     0x8091A2B3C4D5E6F7]))
            with self.subTest(mod=mod.__name__, op="mem-imm"):
                m = run(mod, [0x62, 0xF1, 0x75, 0x08, 0x72, 0x40, 0x01, 0x03],
                        {}, {0: 0x1000}, {0x1010: pack(32, SRC)})
                self.assertEqual(m.xmm[1] & 0xFFFFFFFF, 0x30000000)
            with self.subTest(mod=mod.__name__, op="mem-var"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x14, 0x48, 0x01],
                        {2: pack(32, SRC)}, {0: 0x1000},
                        {0x1010: pack(32, [1, 32, 33, 255])})
                self.assertEqual(m.xmm[1], pack(32, [0xC0000000, 0x12345678,
                                                     0x00000001, 0xBD5B7DDF]))
            with self.subTest(mod=mod.__name__, op="alias-imm"):
                m = run(mod, [0x62, 0xF1, 0x75, 0x08, 0x72, 0xC1, 0x01],
                        {1: pack(32, SRC)})
                self.assertEqual(m.xmm[1] & 0xFFFFFFFF, 0xC0000000)
            with self.subTest(mod=mod.__name__, op="alias-var-src"):
                m = run(mod, [0x62, 0xF2, 0x75, 0x08, 0x14, 0xCB],
                        {1: pack(32, SRC), 3: pack(32, [1, 32, 33, 255])})
                self.assertEqual(m.xmm[1], pack(32, [0xC0000000, 0x12345678,
                                                     0x00000001, 0xBD5B7DDF]))
            with self.subTest(mod=mod.__name__, op="alias-var-count"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x14, 0xC9],
                        {1: pack(32, [1, 32, 33, 255]), 2: pack(32, SRC)})
                self.assertEqual(m.xmm[1], pack(32, [0xC0000000, 0x12345678,
                                                     0x00000001, 0xBD5B7DDF]))


if __name__ == "__main__":
    unittest.main()
