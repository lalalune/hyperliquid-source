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


# vpmovm2b/w/d/q xmm1, k2 (assembler encodings)
CASES = {"vpmovm2b": [0x62, 0xF2, 0x7E, 0x08, 0x28, 0xCA],
         "vpmovm2w": [0x62, 0xF2, 0xFE, 0x08, 0x28, 0xCA],
         "vpmovm2d": [0x62, 0xF2, 0x7E, 0x08, 0x38, 0xCA],
         "vpmovm2q": [0x62, 0xF2, 0xFE, 0x08, 0x38, 0xCA]}


def expand(bits, mask):
    result = 0
    for lane in range(128 // bits):
        if mask >> lane & 1:
            result |= ((1 << bits) - 1) << (bits * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("k", 2), 2))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0x72, 0x7E, 0x08, 0x28, 0xFF])
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpmovm2b", ("x", 15), ("k", 7), 7))
                row = dec(mod, [0x62, 0xF2, 0xFE, 0x08, 0x38, 0xC0])
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpmovm2q", ("x", 0), ("k", 0), 0))
                # EVEX.X cleared is ignored by
                # hardware for this form.
                row = dec(mod, [0x62, 0xB2, 0x7E, 0x08, 0x28, 0xCA])
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovm2b", ("x", 1), ("k", 2)))
                # aaa!=0, z=1, 256-bit, 512-bit,
                # broadcast, V' cleared, vvvv not
                # 1111, wrong pp (66), U=0, wrong
                # mm (0F and 0F3A), wrong opcode
                # (vpmovb2m 29), dest above xmm15
                # (R' cleared), source above k7
                # (B cleared), memory source.
                for raw in ([0x62, 0xF2, 0x7E, 0x09, 0x28, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x88, 0x28, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x28, 0x28, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x48, 0x28, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x18, 0x28, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x00, 0x28, 0xCA],
                            [0x62, 0xF2, 0x76, 0x08, 0x28, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x08, 0x28, 0xCA],
                            [0x62, 0xF2, 0x7A, 0x08, 0x28, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x08, 0x28, 0xCA],
                            [0x62, 0xF3, 0x7E, 0x08, 0x28, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x08, 0x29, 0xCA],
                            [0x62, 0xE2, 0x7E, 0x08, 0x28, 0xCA],
                            [0x62, 0xD2, 0x7E, 0x08, 0x28, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x08, 0x28, 0x0A]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512BW/DQ/VL vectors;
            # dest xmm preset all-ones so a
            # full 128-bit write is proven.
            for name, bits, mask in (("vpmovm2b", 8, 0x9249),
                                     ("vpmovm2w", 16, 0xA5),
                                     ("vpmovm2d", 32, 0x5),
                                     ("vpmovm2q", 64, 0x2)):
                with self.subTest(mod=mod.__name__, op=name):
                    m = run(mod, CASES[name], {1: (1 << 128) - 1},
                            k={2: mask})
                    self.assertEqual(m.xmm[1], expand(bits, mask))
                    self.assertEqual(m.k[2], mask)
            with self.subTest(mod=mod.__name__, op="xmm15-k7"):
                m = run(mod, [0x62, 0x72, 0x7E, 0x08, 0x28, 0xFF],
                        {15: 0, 1: 0x1234}, k={7: 0x9249})
                self.assertEqual((m.xmm[15], m.xmm[1]),
                                 (expand(8, 0x9249), 0x1234))
            with self.subTest(mod=mod.__name__, op="xmm0-k0-q"):
                m = run(mod, [0x62, 0xF2, 0xFE, 0x08, 0x38, 0xC0],
                        {0: (1 << 128) - 1}, k={0: 0x1})
                self.assertEqual(m.xmm[0], (1 << 64) - 1)
            with self.subTest(mod=mod.__name__, op="upper-mask-ignored"):
                m = run(mod, CASES["vpmovm2w"],
                        {1: (1 << 128) - 1}, k={2: 0xFF00})
                self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="all-set"):
                m = run(mod, CASES["vpmovm2b"], {1: 0},
                        k={2: 0xFFFF})
                self.assertEqual(m.xmm[1], (1 << 128) - 1)


if __name__ == "__main__":
    unittest.main()
