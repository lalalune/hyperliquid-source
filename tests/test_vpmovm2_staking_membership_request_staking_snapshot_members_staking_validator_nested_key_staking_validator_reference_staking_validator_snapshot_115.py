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
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    if k is not None:
        machine.k = list(k)
    machine.step(dec(mod, raw))
    return machine


CASES = {"vpmovm2b": [0x62, 0xF2, 0x7E, 0x08, 0x28, 0xCA],
         "vpmovm2w": [0x62, 0xF2, 0xFE, 0x08, 0x28, 0xCA],
         "vpmovm2d": [0x62, 0xF2, 0x7E, 0x08, 0x38, 0xCA],
         "vpmovm2q": [0x62, 0xF2, 0xFE, 0x08, 0x38, 0xCA]}


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b),
                                     (("x", 1), ("k", 2)))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0x72, 0x7E, 0x08, 0x28, 0xD7])
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovm2b", ("x", 10), ("k", 7)))
                row = dec(mod, [0x62, 0xF2, 0xFE, 0x08, 0x38, 0xCF])
                self.assertEqual((row.a, row.b),
                                 (("x", 1), ("k", 7)))
                # Writemask, 256-bit, wrong pp, vvvv != 1111,
                # memory form, EVEX.B/X/R' cleared (source
                # past k7 / dest past xmm15).
                for raw in ([0x62, 0xF2, 0x7E, 0x09, 0x28, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x28, 0x28, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x08, 0x28, 0xCA],
                            [0x62, 0xF2, 0x6E, 0x08, 0x28, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x08, 0x28, 0x0A],
                            [0x62, 0xD2, 0x7E, 0x08, 0x28, 0xCA],
                            [0x62, 0xB2, 0x7E, 0x08, 0x28, 0xCA],
                            [0x62, 0xE2, 0x7E, 0x08, 0x28, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native AVX512BW/DQ/VL vectors.
        vectors = {"vpmovm2b": (0x8001, 0xFF0000000000000000000000000000FF),
                   "vpmovm2w": (0x81, 0xFFFF000000000000000000000000FFFF),
                   "vpmovm2d": (0x9, 0xFFFFFFFF0000000000000000FFFFFFFF),
                   "vpmovm2q": (0x2, 0xFFFFFFFFFFFFFFFF0000000000000000)}
        for mod in MODS:
            for op, (mask, expected) in vectors.items():
                with self.subTest(mod=mod.__name__, op=op):
                    k = [0] * 8
                    k[2] = mask
                    m = run(mod, CASES[op], {1: (1 << 128) - 1}, k=k)
                    self.assertEqual(m.xmm[1], expected)
            with self.subTest(mod=mod.__name__, op="zero-mask"):
                m = run(mod, CASES["vpmovm2b"], {1: (1 << 128) - 1})
                self.assertEqual(m.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()
