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
    machine.k = [0xFF] * 8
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


# vpopcntb xmm1{k2}, xmm2 (merging and zeroing)
BASE = [0x62, 0xF2, 0x7D, 0x0A, 0x54, 0xCA]
BASE_Z = [0x62, 0xF2, 0x7D, 0x8A, 0x54, 0xCA]
HIGH = [0x62, 0x52, 0x7D, 0x0E, 0x54, 0xD4]  # xmm10{k6}, xmm12
MEM = [0x62, 0xF2, 0x7D, 0x0A, 0x54, 0x08]  # xmm1{k2}, [rax]
MEM16 = [0x62, 0xF2, 0x7D, 0x0A, 0x54, 0x48, 0x01]  # [rax+16]
SIB = [0x62, 0xB2, 0x7D, 0x0B, 0x54, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS = [0x62, 0xF2, 0x7D, 0x0A, 0x54, 0xD2]  # xmm2{k2}, xmm2

SRC = [0, 1, 2, 3, 7, 0x0F, 0x10, 0x55,
       0xAA, 0xFF, 0x80, 0x81, 0x3C, 0xC3, 0x96, 0x69]
POP = [0, 1, 1, 2, 3, 4, 1, 4, 4, 8, 1, 2, 4, 4, 4, 4]
OLD = [0xA0 + i for i in range(16)]


def pack(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (8 * lane)
    return result


def want(mask, z):
    return pack([POP[i] if (mask >> i) & 1 else (0 if z else OLD[i])
                 for i in range(16)])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, BASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpopcntb", ("x", 1), ("x", 2),
                                  2 << 12, 6, 16))
                row = dec(mod, BASE_Z)
                self.assertEqual(row.cc, 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 10), ("x", 12), 6 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False),
                                  2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size),
                                 (("m", 0, None, 1, 16, False), 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 3 << 12))
                # unmasked, z without mask, EVEX.b (register
                # and memory; no byte broadcast), L'L, V'=0,
                # pp none/F3/F2, W=1 (vpopcntw is a separate
                # variant), U=0, EVEX.vvvv other than 1111,
                # m-mmmm 00/0F/0F3A, reserved P0 bits,
                # destination xmm17, source xmm19, legacy
                # prefix or REX before EVEX
                for raw in ([0x62, 0xF2, 0x7D, 0x08, 0x54, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x88, 0x54, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x1A, 0x54, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x1A, 0x54, 0x08],
                            [0x62, 0xF2, 0x7D, 0x2A, 0x54, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x4A, 0x54, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x6A, 0x54, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x02, 0x54, 0xCA],
                            [0x62, 0xF2, 0x7C, 0x0A, 0x54, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x54, 0xCA],
                            [0x62, 0xF2, 0x7F, 0x0A, 0x54, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x54, 0xCA],
                            [0x62, 0xF2, 0x79, 0x0A, 0x54, 0xCA],
                            [0x62, 0xF2, 0x75, 0x0A, 0x54, 0xCA],
                            [0x62, 0xF0, 0x7D, 0x0A, 0x54, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x54, 0xCA],
                            [0x62, 0xF3, 0x7D, 0x0A, 0x54, 0xCA],
                            [0x62, 0xF6, 0x7D, 0x0A, 0x54, 0xCA],
                            [0x62, 0xFA, 0x7D, 0x0A, 0x54, 0xCA],
                            [0x62, 0xE2, 0x7D, 0x0A, 0x54, 0xCA],
                            [0x62, 0xB2, 0x7D, 0x0A, 0x54, 0xCB],
                            [0x66, 0x62, 0xF2, 0x7D, 0x0A, 0x54, 0xCA],
                            [0x48, 0x62, 0xF2, 0x7D, 0x0A, 0x54, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Native vectors: source bytes SRC have
                # population counts POP, destination preset
                # to OLD, under merging and zeroing.
                for mask in (0, 1, 0x8000, 0x5555, 0xAAAA, 0xFFFF,
                             0x00F0, 0x1234):
                    m = run(mod, BASE, {1: pack(OLD), 2: pack(SRC)},
                            k={2: mask})
                    self.assertEqual(m.xmm[1], want(mask, False), mask)
                    m = run(mod, BASE_Z, {1: pack(OLD), 2: pack(SRC)},
                            k={2: mask})
                    self.assertEqual(m.xmm[1], want(mask, True), mask)
                # mask bits above lane 15 are ignored
                m = run(mod, BASE, {1: pack(OLD), 2: pack(SRC)},
                        k={2: 0x15555})
                self.assertEqual(m.xmm[1], want(0x5555, False))
                m = run(mod, BASE_Z, {1: pack(OLD), 2: pack(SRC)},
                        k={2: 0x10000})
                self.assertEqual(m.xmm[1], 0)
                # high registers
                m = run(mod, HIGH, {10: pack(OLD), 12: pack(SRC)},
                        k={6: 0x8001})
                self.assertEqual(m.xmm[10], want(0x8001, False))
                # mem128 source
                m = run(mod, MEM, {1: pack(OLD)}, regs={0: 0x1000},
                        mem={0x1000: pack(SRC)}, k={2: 0xAAAA})
                self.assertEqual(m.xmm[1], want(0xAAAA, False))
                # destination aliases the source: unmasked
                # lanes keep the original source byte
                m = run(mod, ALIAS, {2: pack(SRC)}, k={2: 0x5555})
                self.assertEqual(m.xmm[2], pack(
                    [POP[i] if i % 2 == 0 else SRC[i] for i in range(16)]))


if __name__ == "__main__":
    unittest.main()
