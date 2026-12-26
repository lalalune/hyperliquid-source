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
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    if k is not None:
        machine.k = [0] * 8
        for index, value in k.items():
            machine.k[index] = value
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


CASES = {"vpblendmb": [0x62, 0xF2, 0x6D, 0x09, 0x66, 0xCB],
         "vpblendmw": [0x62, 0xF2, 0xED, 0x8A, 0x66, 0xCB],
         "vpblendmd": [0x62, 0xF2, 0x6D, 0x09, 0x64, 0xCB],
         "vpblendmq": [0x62, 0xF2, 0xED, 0x09, 0x64, 0xCB],
         "vblendmps": [0x62, 0xF2, 0x6D, 0x09, 0x65, 0xCB],
         "vblendmpd": [0x62, 0xF2, 0xED, 0x09, 0x65, 0xCB]}


def pack(values, bits):
    return sum(v << (bits * i) for i, v in enumerate(values))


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
                    self.assertEqual(row.target,
                                     10 if op == "vpblendmw" else 1)
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0x52, 0x2D, 0x0B, 0x64, 0xCB])
                self.assertEqual((row.a, row.b, row.cc, row.target),
                                 (("x", 9), ("x", 11), 10, 3))
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x09, 0x66, 0x48, 0x01])
                self.assertEqual(row.b, ("m", 0, None, 1, 16, False))
                for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x66, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x88, 0x66, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x29, 0x66, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x19, 0x66, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x01, 0x66, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x09, 0x66, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x09, 0x66, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x09, 0x66, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x09, 0x66, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x09, 0x67, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpblendmb"):
                src1 = int.from_bytes(bytes(range(16)), "little")
                src2 = int.from_bytes(bytes(0xA0 + i for i in range(16)),
                                      "little")
                m = run(mod, CASES["vpblendmb"], {2: src1, 3: src2},
                        k={1: 0x8001})
                self.assertEqual(m.xmm[1], int.from_bytes(
                    bytes([0xA0] + list(range(1, 15)) + [0xAF]),
                    "little"))
                with self.assertRaises(mod.Halt):
                    run(mod, CASES["vpblendmb"], {2: src1, 3: src2})
            with self.subTest(mod=mod.__name__, op="vpblendmw"):
                m = run(mod, CASES["vpblendmw"],
                        {2: pack([10 + i for i in range(8)], 16),
                         3: pack([100 + i for i in range(8)], 16)},
                        k={2: 0x55})
                self.assertEqual(m.xmm[1], pack(
                    [100, 0, 102, 0, 104, 0, 106, 0], 16))
            with self.subTest(mod=mod.__name__, op="vpblendmd"):
                raw = [0x62, 0xF2, 0x6D, 0x89, 0x64, 0xCB]
                m = run(mod, raw, {2: pack([10, 20, 30, 40], 32),
                                   3: pack([1, 2, 3, 4], 32)},
                        k={1: 0x5})
                self.assertEqual(m.xmm[1], pack([1, 0, 3, 0], 32))
            with self.subTest(mod=mod.__name__, op="vpblendmq"):
                m = run(mod, CASES["vpblendmq"],
                        {2: pack([10, 20], 64), 3: pack([1, 2], 64)},
                        k={1: 0x2})
                self.assertEqual(m.xmm[1], pack([10, 2], 64))
            with self.subTest(mod=mod.__name__, op="vblendmps"):
                m = run(mod, CASES["vblendmps"],
                        {2: pack([10, 20, 30, 40], 32),
                         3: pack([1, 2, 3, 4], 32)}, k={1: 0xA})
                self.assertEqual(m.xmm[1], pack([10, 2, 30, 4], 32))
            with self.subTest(mod=mod.__name__, op="vblendmpd"):
                m = run(mod, CASES["vblendmpd"],
                        {2: pack([10, 20], 64), 3: pack([1, 2], 64)},
                        k={1: 0x1})
                self.assertEqual(m.xmm[1], pack([1, 20], 64))
            with self.subTest(mod=mod.__name__, op="mem"):
                src1 = int.from_bytes(bytes(range(16)), "little")
                src2 = int.from_bytes(bytes(0xA0 + i for i in range(16)),
                                      "little")
                m = run(mod, [0x62, 0xF2, 0x6D, 0x09, 0x66, 0x48, 0x01],
                        {2: src1}, {0: 0x1000}, {0x1010: src2},
                        k={1: 0xFFFF})
                self.assertEqual(m.xmm[1], src2)


if __name__ == "__main__":
    unittest.main()
