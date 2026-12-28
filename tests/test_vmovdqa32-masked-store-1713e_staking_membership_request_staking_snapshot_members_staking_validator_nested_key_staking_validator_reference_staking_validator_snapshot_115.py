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



# vmovdqa32 [rax]{k2}, xmm1 (masked store, no zeroing)
def base():
    return [0x62, 0xF1, 0x7D, 0x0A, 0x7F, 0x08]


HIGH = [0x62, 0x71, 0x7D, 0x0F, 0x7F, 0x18]  # [rax]{k7}, xmm11
HIGH9 = [0x62, 0x71, 0x7D, 0x0F, 0x7F, 0x08]  # [rax]{k7}, xmm9
MEM16 = [0x62, 0xF1, 0x7D, 0x0A, 0x7F, 0x48, 0x01]  # [rax+16]{k2}
MEMM16 = [0x62, 0xF1, 0x7D, 0x0A, 0x7F, 0x48, 0xFF]  # [rax-16]{k2}
SIB = [0x62, 0xB1, 0x7D, 0x0B, 0x7F, 0x0C, 0x01]  # [rcx+r8]{k3}, xmm1


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (32 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vmovdqa32", ("m", 0, None, 1, 0, False),
                                  ("x", 1), 2 << 12, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("m", 0, None, 1, 0, False), ("x", 11), 7 << 12))
                row = dec(mod, HIGH9)
                self.assertEqual(row.b, ("x", 9))
                row = dec(mod, MEM16)
                self.assertEqual((row.a, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 << 12, 7))
                row = dec(mod, MEMM16)
                self.assertEqual(row.a, ("m", 0, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.cc),
                                 (("m", 1, 8, 1, 0, False), 3 << 12))
                # unmasked, z=1 (no zeroing on a store),
                # z without mask, EVEX.b, L'L, V'=0,
                # pp none/F3/F2, W=1 (vmovdqa64), vvvv
                # other than 1111, m-mmmm 00/0F38/0F3A,
                # opcode 6F load / 6E, mod=3 register
                # form, src xmm17, legacy prefix/REX
                for raw in ([0x62, 0xF1, 0x7D, 0x08, 0x7F, 0x08],
                            [0x62, 0xF1, 0x7D, 0x8A, 0x7F, 0x08],
                            [0x62, 0xF1, 0x7D, 0x88, 0x7F, 0x08],
                            [0x62, 0xF1, 0x7D, 0x1A, 0x7F, 0x08],
                            [0x62, 0xF1, 0x7D, 0x2A, 0x7F, 0x08],
                            [0x62, 0xF1, 0x7D, 0x4A, 0x7F, 0x08],
                            [0x62, 0xF1, 0x7D, 0x6A, 0x7F, 0x08],
                            [0x62, 0xF1, 0x7D, 0x02, 0x7F, 0x08],
                            [0x62, 0xF1, 0x7C, 0x0A, 0x7F, 0x08],
                            [0x62, 0xF1, 0x7E, 0x0A, 0x7F, 0x08],
                            [0x62, 0xF1, 0x7F, 0x0A, 0x7F, 0x08],
                            [0x62, 0xF1, 0xFD, 0x0A, 0x7F, 0x08],
                            [0x62, 0xF1, 0x75, 0x0A, 0x7F, 0x08],
                            [0x62, 0xF0, 0x7D, 0x0A, 0x7F, 0x08],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x7F, 0x08],
                            [0x62, 0xF3, 0x7D, 0x0A, 0x7F, 0x08],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x6F, 0x08],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x6E, 0x08],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x7F, 0xC8],
                            [0x62, 0xE1, 0x7D, 0x0A, 0x7F, 0x08],
                            [0x66, 0x62, 0xF1, 0x7D, 0x0A, 0x7F, 0x08],
                            [0x48, 0x62, 0xF1, 0x7D, 0x0A, 0x7F, 0x08]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: src 11111111/22222222/SNaN/44444444,
        # old memory AAAA/BBBB/CCCC/DDDD
        src = pack_bits([0x11111111, 0x22222222, 0x7F800001, 0x44444444])
        old = pack_bits([0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, base(), {1: src}, {0: 0x1000}, {0x1000: old}, k={2: 0xF})
                self.assertEqual(m.memory.read(0x1000, 16), src)
                m = run(mod, base(), {1: src}, {0: 0x1000}, {0x1000: old}, k={2: 0x5})
                self.assertEqual(m.memory.read(0x1000, 16), pack_bits(
                    [0x11111111, 0xBBBBBBBB, 0x7F800001, 0xDDDDDDDD]))
                m = run(mod, base(), {1: src}, {0: 0x1000}, {0x1000: old}, k={2: 0xA})
                self.assertEqual(m.memory.read(0x1000, 16), pack_bits(
                    [0xAAAAAAAA, 0x22222222, 0xCCCCCCCC, 0x44444444]))
                m = run(mod, base(), {1: src}, {0: 0x1000}, {0x1000: old}, k={2: 0})
                self.assertEqual(m.memory.read(0x1000, 16), old)
                m = run(mod, base(), {1: src}, {0: 0x1000}, {0x1000: old}, k={2: 0xF0})
                self.assertEqual(m.memory.read(0x1000, 16), old)
                m = run(mod, HIGH, {11: src}, {0: 0x1000}, {0x1000: old}, k={7: 0xF})
                self.assertEqual(m.memory.read(0x1000, 16), src)
                m = run(mod, MEM16, {1: src}, {0: 0x1000},
                        {0x1000: old, 0x1010: old}, k={2: 0x5})
                self.assertEqual(m.memory.read(0x1000, 16), old)
                self.assertEqual(m.memory.read(0x1010, 16), pack_bits(
                    [0x11111111, 0xBBBBBBBB, 0x7F800001, 0xDDDDDDDD]))
                m = run(mod, SIB, {1: src}, {1: 0x1000, 8: 16},
                        {0x1000: old, 0x1010: old}, k={3: 0xF})
                self.assertEqual(m.memory.read(0x1010, 16), src)


if __name__ == "__main__":
    unittest.main()
