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



# vmovdqa64 xmm1{k2}, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF1, 0xFD, 0x8A if z else 0x0A, 0x6F, 0xCB]


HIGH = [0x62, 0x51, 0xFD, 0x0F, 0x6F, 0xCB]  # xmm9{k7}, xmm11
MEM = [0x62, 0xF1, 0xFD, 0x0A, 0x6F, 0x08]  # xmm1{k2}, [rax]
MEM16 = [0x62, 0xF1, 0xFD, 0x8A, 0x6F, 0x48, 0x01]  # {z} [rax+16]
SIB = [0x62, 0xB1, 0xFD, 0x0B, 0x6F, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS = [0x62, 0xF1, 0xFD, 0x0A, 0x6F, 0xC9]  # xmm1{k2}, xmm1
ALIASZ = [0x62, 0xF1, 0xFD, 0x8A, 0x6F, 0xC9]  # {z} xmm1{k2}, xmm1


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (64 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vmovdqa64", ("x", 1), ("x", 3), 2 << 12, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 << 12 | 1 << 15, 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 3 << 12))
                # unmasked, z without mask, EVEX.b reg/mem,
                # L'L, V'=0, vvvv reserved, pp none/F3/F2,
                # W=0 vmovdqa32, m-mmmm 00/0F38/0F3A,
                # opcode 7f store, U=0, reserved P0 bit,
                # dest/src above xmm15, legacy prefix/REX
                for raw in ([0x62, 0xF1, 0xFD, 0x08, 0x6F, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x88, 0x6F, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x1A, 0x6F, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x1A, 0x6F, 0x08],
                            [0x62, 0xF1, 0xFD, 0x2A, 0x6F, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x4A, 0x6F, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x6A, 0x6F, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x02, 0x6F, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0A, 0x6F, 0xCB],
                            [0x62, 0xF1, 0xFC, 0x0A, 0x6F, 0xCB],
                            [0x62, 0xF1, 0xFE, 0x0A, 0x6F, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x0A, 0x6F, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x6F, 0xCB],
                            [0x62, 0xF0, 0xFD, 0x0A, 0x6F, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x6F, 0xCB],
                            [0x62, 0xF3, 0xFD, 0x0A, 0x6F, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x0A, 0x7F, 0xCB],
                            [0x62, 0xF1, 0xF9, 0x0A, 0x6F, 0xCB],
                            [0x62, 0xF5, 0xFD, 0x0A, 0x6F, 0xCB],
                            [0x62, 0xE1, 0xFD, 0x0A, 0x6F, 0xCB],
                            [0x62, 0xB1, 0xFD, 0x0A, 0x6F, 0xCB],
                            [0x66, 0x62, 0xF1, 0xFD, 0x0A, 0x6F, 0xCB],
                            [0x48, 0x62, 0xF1, 0xFD, 0x0A, 0x6F, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: bit-exact qword lanes
        src = pack_bits([0x0123456789ABCDEF, 0xFEDCBA9876543210])
        old = pack_bits([0x1111111111111111, 0x2222222222222222])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, base(), {3: src, 1: old}, k={2: 3})
                self.assertEqual(m.xmm[1], src)
                # SNaN payloads move unchanged, no quieting
                snan = pack_bits([0x7FF0000000000001, 0xFFF0000000000002])
                m = run(mod, base(), {3: snan, 1: old}, k={2: 3})
                self.assertEqual(m.xmm[1], snan)
                m = run(mod, HIGH, {11: src}, k={7: 3})
                self.assertEqual(m.xmm[9], src)
                m = run(mod, MEM, {1: old}, {0: 0x1000}, {0x1000: src}, k={2: 2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x1111111111111111, 0xFEDCBA9876543210]))
                m = run(mod, MEM16, {1: old}, {0: 0x1000},
                        {0x1000: (1 << 128) - 1, 0x1010: src}, k={2: 3})
                self.assertEqual(m.xmm[1], src)
                # Per-lane merging / zeroing (native):
                m = run(mod, base(), {1: old, 3: src}, k={2: 1})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x0123456789ABCDEF, 0x2222222222222222]))
                m = run(mod, base(z=1), {1: old, 3: src}, k={2: 1})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x0123456789ABCDEF, 0]))
                m = run(mod, base(), {1: old, 3: src}, k={2: 2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x1111111111111111, 0xFEDCBA9876543210]))
                m = run(mod, base(z=1), {1: old, 3: src}, k={2: 2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0, 0xFEDCBA9876543210]))
                m = run(mod, base(), {1: old, 3: src}, k={2: 0})
                self.assertEqual(m.xmm[1], old)
                m = run(mod, base(z=1), {1: old, 3: src}, k={2: 0})
                self.assertEqual(m.xmm[1], 0)
                # Mask bits above lane 1 ignored (native)
                m = run(mod, base(), {1: old, 3: src}, k={2: 4})
                self.assertEqual(m.xmm[1], old)
                m = run(mod, base(z=1), {1: old, 3: src}, k={2: 4})
                self.assertEqual(m.xmm[1], 0)
                m = run(mod, base(), {1: old, 3: src}, k={2: 5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x0123456789ABCDEF, 0x2222222222222222]))
                m = run(mod, base(z=1), {1: old, 3: src}, k={2: 6})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0, 0xFEDCBA9876543210]))
                # SNaN in an inactive lane is not quieted
                m = run(mod, base(), {1: old, 3: snan}, k={2: 2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x1111111111111111, 0xFFF0000000000002]))
                m = run(mod, base(z=1), {1: old, 3: snan}, k={2: 1})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x7FF0000000000001, 0]))
                # Aliasing the source (native)
                m = run(mod, ALIAS, {1: src}, k={2: 1})
                self.assertEqual(m.xmm[1], src)
                m = run(mod, ALIASZ, {1: src}, k={2: 2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0, 0xFEDCBA9876543210]))


if __name__ == "__main__":
    unittest.main()
