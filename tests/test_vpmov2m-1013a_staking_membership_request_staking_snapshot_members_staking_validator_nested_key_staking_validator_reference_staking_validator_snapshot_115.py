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
    machine.k = [0xFF] * 8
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


# vpmovb2m/vpmovw2m/vpmovd2m/vpmovq2m k1, xmm2
CASES = {"vpmovb2m": [0x62, 0xF2, 0x7E, 0x08, 0x29, 0xCA],
         "vpmovw2m": [0x62, 0xF2, 0xFE, 0x08, 0x29, 0xCA],
         "vpmovd2m": [0x62, 0xF2, 0x7E, 0x08, 0x39, 0xCA],
         "vpmovq2m": [0x62, 0xF2, 0xFE, 0x08, 0x39, 0xCA]}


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
                                     (("k", 1), ("x", 2), 0))
            with self.subTest(mod=mod.__name__):
                # writemask, 256-bit, broadcast, zeroing,
                # wrong pp (F3), U=0, vvvv not 1111b,
                # wrong mm, R cleared (dest past k7),
                # R' cleared, source past xmm15 (X
                # cleared), memory source (mod != 3).
                for raw in ([0x62, 0xF2, 0x7E, 0x09, 0x29, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x28, 0x29, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x48, 0x29, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x88, 0x29, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x08, 0x29, 0xCA],
                            [0x62, 0xF2, 0x7A, 0x08, 0x29, 0xCA],
                            [0x62, 0xF2, 0x76, 0x08, 0x29, 0xCA],
                            [0x62, 0xF3, 0x7E, 0x08, 0x29, 0xCA],
                            [0x62, 0x72, 0x7E, 0x08, 0x29, 0xCA],
                            [0x62, 0xE2, 0x7E, 0x08, 0x29, 0xCA],
                            [0x62, 0xB2, 0x7E, 0x08, 0x29, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x08, 0x29, 0x48, 0x01]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512BW/DQ/VL vectors; k preset
            # to 0xFF in run() proves upper bits zeroed
            # where the element count is below 8.
            with self.subTest(mod=mod.__name__, op="vpmovb2m"):
                m = run(mod, CASES["vpmovb2m"],
                        {2: pack(8, [0x80, 1] * 8)})
                self.assertEqual(m.k[1], 0x5555)
            with self.subTest(mod=mod.__name__, op="vpmovw2m"):
                m = run(mod, CASES["vpmovw2m"],
                        {2: pack(16, [0x8000, 1, 0xFFFF, 0x7FFF,
                                      0x8001, 0, 0xFF00, 0x00FF])})
                self.assertEqual(m.k[1], 0x55)
            with self.subTest(mod=mod.__name__, op="vpmovd2m"):
                m = run(mod, CASES["vpmovd2m"],
                        {2: pack(32, [0x80000000, 0x7FFFFFFF,
                                      0, 0xFFFFFFFF])})
                self.assertEqual(m.k[1], 0b1001)
            with self.subTest(mod=mod.__name__, op="vpmovq2m"):
                m = run(mod, CASES["vpmovq2m"],
                        {2: pack(64, [5, 0xFFFFFFFFFFFFFFFF])})
                self.assertEqual(m.k[1], 0b10)
                m = run(mod, CASES["vpmovq2m"],
                        {2: pack(64, [0x8000000000000000, 5])})
                self.assertEqual(m.k[1], 0b01)

if __name__ == "__main__":
    unittest.main()
