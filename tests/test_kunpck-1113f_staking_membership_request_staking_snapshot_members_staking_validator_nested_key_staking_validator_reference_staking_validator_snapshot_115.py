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


# kunpckbw/wd/dq k1, k2, k3
CASES = {"kunpckbw": [0xC5, 0xED, 0x4B, 0xCB],
         "kunpckwd": [0xC5, 0xEC, 0x4B, 0xCB],
         "kunpckdq": [0xC4, 0xE1, 0xEC, 0x4B, 0xCB]}


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("k", 1), ("k", 3), 2))
            with self.subTest(mod=mod.__name__):
                # Three-byte VEX forms of bw/wd (W=0) and
                # X/B cleared on dq (ignored by the CPU).
                row = dec(mod, [0xC4, 0xE1, 0x6D, 0x4B, 0xCB])
                self.assertEqual((row.op, row.size), ("kunpckbw", 5))
                row = dec(mod, [0xC4, 0xE1, 0x6C, 0x4B, 0xCB])
                self.assertEqual((row.op, row.size), ("kunpckwd", 5))
                row = dec(mod, [0xC4, 0x81, 0xEC, 0x4B, 0xCB])
                self.assertEqual((row.op, row.size), ("kunpckdq", 5))
                row = dec(mod, [0xC5, 0xCD, 0x4B, 0xFD])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 7), ("k", 5), 6))
                # L cleared, pp=10/11, W=1 with pp=01,
                # R cleared (dest above k7), vvvv high
                # bit cleared (src1 above k7), memory
                # form (mod != 3), wrong m-mmmm.
                for raw in ([0xC5, 0xE9, 0x4B, 0xCB],
                            [0xC5, 0xEE, 0x4B, 0xCB],
                            [0xC5, 0xEF, 0x4B, 0xCB],
                            [0xC4, 0xE1, 0xED | 0x80, 0x4B, 0xCB],
                            [0xC5, 0x6D, 0x4B, 0xCB],
                            [0xC5, 0xB9, 0x4B, 0xCB],
                            [0xC5, 0xED, 0x4B, 0x0B],
                            [0xC4, 0xE2, 0xEC, 0x4B, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512BW/DQ vectors.
            with self.subTest(mod=mod.__name__, op="kunpckbw"):
                m = run(mod, CASES["kunpckbw"], {}, k={2: 0xAB, 3: 0xCD})
                self.assertEqual(m.k[1], 0xABCD)
            with self.subTest(mod=mod.__name__, op="kunpckwd"):
                m = run(mod, CASES["kunpckwd"], {},
                        k={2: 0x1234, 3: 0x5678})
                self.assertEqual(m.k[1], 0x12345678)
            with self.subTest(mod=mod.__name__, op="kunpckdq"):
                m = run(mod, CASES["kunpckdq"], {},
                        k={2: 0x11223344, 3: 0x55667788})
                self.assertEqual(m.k[1], 0x1122334455667788)
            with self.subTest(mod=mod.__name__, op="high-bits"):
                m = run(mod, CASES["kunpckbw"], {},
                        k={2: (1 << 64) - 1, 3: 0})
                self.assertEqual(m.k[1], 0xFF00)
                m = run(mod, CASES["kunpckdq"], {},
                        k={2: 0xFFFFFFFF00000000, 3: 0})
                self.assertEqual(m.k[1], 0)
            with self.subTest(mod=mod.__name__, op="alias-src1"):
                m = run(mod, [0xC5, 0xED, 0x4B, 0xD3], {},
                        k={2: 0x3C, 3: 0xC3})
                self.assertEqual(m.k[2], 0x3CC3)
            with self.subTest(mod=mod.__name__, op="alias-src2"):
                m = run(mod, [0xC5, 0xED, 0x4B, 0xDB], {},
                        k={2: 0x3C, 3: 0xC3})
                self.assertEqual(m.k[3], 0x3CC3)
            with self.subTest(mod=mod.__name__, op="zero"):
                m = run(mod, CASES["kunpckwd"], {}, k={2: 0, 3: 0})
                self.assertEqual(m.k[1], 0)


if __name__ == "__main__":
    unittest.main()
