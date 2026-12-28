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



# vmovdqa64 [rax]{k2}, xmm3 (masked store, no zeroing)
BASE = [0x62, 0xF1, 0xFD, 0x0A, 0x7F, 0x18]
HIGH = [0x62, 0x71, 0xFD, 0x0F, 0x7F, 0x19]  # [rcx]{k7}, xmm11
MEM16 = [0x62, 0xF1, 0xFD, 0x0A, 0x7F, 0x48, 0x01]  # [rax+16]{k2}, xmm1
MEMN16 = [0x62, 0xF1, 0xFD, 0x0A, 0x7F, 0x48, 0xFF]  # [rax-16]{k2}, xmm1
SIB = [0x62, 0xB1, 0xFD, 0x0B, 0x7F, 0x0C, 0x01]  # [rcx+r8]{k3}, xmm1
BASER8 = [0x62, 0xD1, 0xFD, 0x0A, 0x7F, 0x18]  # [r8]{k2}, xmm3


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (64 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, BASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vmovdqa64", ("m", 0, None, 1, 0, False),
                                  ("x", 3), 2 << 12, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("m", 1, None, 1, 0, False), ("x", 11), 7 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.a, row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), ("x", 1), 2 << 12, 7))
                row = dec(mod, MEMN16)
                self.assertEqual(row.a, ("m", 0, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), ("x", 1), 3 << 12))
                row = dec(mod, BASER8)
                self.assertEqual(row.a, ("m", 8, None, 1, 0, False))
                # unmasked, z=1, z without mask, EVEX.b,
                # L'L, V'=0, vvvv reserved, pp none/F3/F2,
                # W=0 vmovdqa32, m-mmmm 00/0F38/0F3A,
                # opcode 6f load, register (mod=3) form,
                # U=0, reserved P0 bit, src above xmm15,
                # legacy prefix/REX before EVEX
                for raw in ([0x62, 0xF1, 0xFD, 0x08, 0x7F, 0x18],
                            [0x62, 0xF1, 0xFD, 0x8A, 0x7F, 0x18],
                            [0x62, 0xF1, 0xFD, 0x88, 0x7F, 0x18],
                            [0x62, 0xF1, 0xFD, 0x1A, 0x7F, 0x18],
                            [0x62, 0xF1, 0xFD, 0x2A, 0x7F, 0x18],
                            [0x62, 0xF1, 0xFD, 0x4A, 0x7F, 0x18],
                            [0x62, 0xF1, 0xFD, 0x6A, 0x7F, 0x18],
                            [0x62, 0xF1, 0xFD, 0x02, 0x7F, 0x18],
                            [0x62, 0xF1, 0xED, 0x0A, 0x7F, 0x18],
                            [0x62, 0xF1, 0xFC, 0x0A, 0x7F, 0x18],
                            [0x62, 0xF1, 0xFE, 0x0A, 0x7F, 0x18],
                            [0x62, 0xF1, 0xFF, 0x0A, 0x7F, 0x18],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x7F, 0x18],
                            [0x62, 0xF0, 0xFD, 0x0A, 0x7F, 0x18],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x7F, 0x18],
                            [0x62, 0xF3, 0xFD, 0x0A, 0x7F, 0x18],
                            [0x62, 0xF1, 0xFD, 0x0A, 0x6F, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x0A, 0x7F, 0xCB],
                            [0x62, 0xF1, 0xF9, 0x0A, 0x7F, 0x18],
                            [0x62, 0xF5, 0xFD, 0x0A, 0x7F, 0x18],
                            [0x62, 0xE1, 0xFD, 0x0A, 0x7F, 0x08],
                            [0x66, 0x62, 0xF1, 0xFD, 0x0A, 0x7F, 0x18],
                            [0x48, 0x62, 0xF1, 0xFD, 0x0A, 0x7F, 0x18]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: bit-exact qword lanes to memory,
        # inactive lanes leave memory bytes untouched
        src = pack_bits([0x0123456789ABCDEF, 0xFEDCBA9876543210])
        old = pack_bits([0x1111111111111111, 0x2222222222222222])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, BASE, {3: src}, {0: 0x1000}, {0x1000: old}, k={2: 3})
                self.assertEqual(m.memory.read(0x1000, 16), src)
                self.assertEqual(m.xmm[3], src)
                # SNaN payloads move unchanged, no quieting
                snan = pack_bits([0x7FF0000000000001, 0xFFF0000000000002])
                m = run(mod, BASE, {3: snan}, {0: 0x1000}, {0x1000: old}, k={2: 3})
                self.assertEqual(m.memory.read(0x1000, 16), snan)
                m = run(mod, HIGH, {11: src}, {1: 0x1000}, {0x1000: old}, k={7: 1})
                self.assertEqual(m.memory.read(0x1000, 16), pack_bits(
                    [0x0123456789ABCDEF, 0x2222222222222222]))
                m = run(mod, MEM16, {1: src}, {0: 0x1000},
                        {0x1000: (1 << 128) - 1, 0x1010: old}, k={2: 2})
                self.assertEqual(m.memory.read(0x1010, 16), pack_bits(
                    [0x1111111111111111, 0xFEDCBA9876543210]))
                self.assertEqual(m.memory.read(0x1000, 16), (1 << 128) - 1)
                m = run(mod, SIB, {1: src}, {1: 0x1000, 8: 0x10},
                        {0x1010: old}, k={3: 3})
                self.assertEqual(m.memory.read(0x1010, 16), src)
                # Per-lane partial-mask store (native):
                m = run(mod, BASE, {3: src}, {0: 0x1000}, {0x1000: old}, k={2: 1})
                self.assertEqual(m.memory.read(0x1000, 16), pack_bits(
                    [0x0123456789ABCDEF, 0x2222222222222222]))
                m = run(mod, BASE, {3: src}, {0: 0x1000}, {0x1000: old}, k={2: 2})
                self.assertEqual(m.memory.read(0x1000, 16), pack_bits(
                    [0x1111111111111111, 0xFEDCBA9876543210]))
                m = run(mod, BASE, {3: src}, {0: 0x1000}, {0x1000: old}, k={2: 0})
                self.assertEqual(m.memory.read(0x1000, 16), old)
                # Mask bits above lane 1 ignored (native)
                m = run(mod, BASE, {3: src}, {0: 0x1000}, {0x1000: old}, k={2: 4})
                self.assertEqual(m.memory.read(0x1000, 16), old)
                m = run(mod, BASE, {3: src}, {0: 0x1000}, {0x1000: old}, k={2: 5})
                self.assertEqual(m.memory.read(0x1000, 16), pack_bits(
                    [0x0123456789ABCDEF, 0x2222222222222222]))
                m = run(mod, BASE, {3: src}, {0: 0x1000}, {0x1000: old}, k={2: 6})
                self.assertEqual(m.memory.read(0x1000, 16), pack_bits(
                    [0x1111111111111111, 0xFEDCBA9876543210]))
                # SNaN in an inactive lane is not written
                m = run(mod, BASE, {3: snan}, {0: 0x1000}, {0x1000: old}, k={2: 2})
                self.assertEqual(m.memory.read(0x1000, 16), pack_bits(
                    [0x1111111111111111, 0xFFF0000000000002]))
                m = run(mod, BASE, {3: snan}, {0: 0x1000}, {0x1000: old}, k={2: 1})
                self.assertEqual(m.memory.read(0x1000, 16), pack_bits(
                    [0x7FF0000000000001, 0x2222222222222222]))


if __name__ == "__main__":
    unittest.main()
