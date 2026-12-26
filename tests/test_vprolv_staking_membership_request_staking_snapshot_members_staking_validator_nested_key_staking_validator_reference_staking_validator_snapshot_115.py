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


# dest xmm1, value source xmm2 (vvvv), count source xmm3.
CASES = {"vprorvd": [0x62, 0xF2, 0x6D, 0x08, 0x14, 0xCB],
         "vprolvd": [0x62, 0xF2, 0x6D, 0x08, 0x15, 0xCB],
         "vprorvq": [0x62, 0xF2, 0xED, 0x08, 0x14, 0xCB],
         "vprolvq": [0x62, 0xF2, 0xED, 0x08, 0x15, 0xCB]}


def pack(lanes, bits):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


# Native AVX512F/VL vectors (low lane first); counts at and
# above the width are included on purpose (masked modulo
# the element width).
DWORDS = [0x80000001, 0x12345678, 0xFFFFFFFF, 0x00000001]
DCOUNTS = [1, 32, 33, 255]
EXPECTED_D = {
    "vprolvd": [0x00000003, 0x12345678, 0xFFFFFFFF, 0x80000000],
    "vprorvd": [0xC0000000, 0x12345678, 0xFFFFFFFF, 0x00000002],
}
QWORDS = [0x8000000000000001, 0x0123456789ABCDEF]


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
                # Memory count source and scaled disp8.
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x15, 0x08])
                self.assertEqual(row.b[0], "m")
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x15, 0x48, 0x04])
                self.assertEqual(row.b[4], 64)
                # Writemask, 256-bit length and wrong pp are
                # not claimed.
                for raw in ([0x62, 0xF2, 0x6D, 0x09, 0x15, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x28, 0x15, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x08, 0x15, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for op, expected in EXPECTED_D.items():
                with self.subTest(mod=mod.__name__, op=op):
                    m = run(mod, CASES[op],
                            {2: pack(DWORDS, 32), 3: pack(DCOUNTS, 32)})
                    self.assertEqual(m.xmm[1], pack(expected, 32))
            with self.subTest(mod=mod.__name__, op="vprolvq"):
                m = run(mod, CASES["vprolvq"],
                        {2: pack(QWORDS, 64), 3: pack([64, 65], 64)})
                self.assertEqual(
                    m.xmm[1],
                    pack([0x8000000000000001,
                          0x02468ACF13579BDE], 64))
            with self.subTest(mod=mod.__name__, op="vprorvq"):
                m = run(mod, CASES["vprorvq"],
                        {2: pack(QWORDS, 64), 3: pack([1, 127], 64)})
                self.assertEqual(
                    m.xmm[1],
                    pack([0xC000000000000000,
                          0x02468ACF13579BDE], 64))
                # Memory count source.
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x15, 0x08],
                        {2: pack(DWORDS, 32)}, {0: 0x1000},
                        {0x1000: pack(DCOUNTS, 32)})
                self.assertEqual(
                    m.xmm[1], pack(EXPECTED_D["vprolvd"], 32))


if __name__ == "__main__":
    unittest.main()
