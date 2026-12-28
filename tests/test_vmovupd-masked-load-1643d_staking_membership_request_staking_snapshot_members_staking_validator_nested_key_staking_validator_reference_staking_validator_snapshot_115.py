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



# vmovupd xmm1{k2}, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF1, 0xFD, 0x8A if z else 0x0A, 0x10, 0xCB]


HIGH = [0x62, 0x51, 0xFD, 0x0F, 0x10, 0xCB]  # xmm9{k7}, xmm11
MEM = [0x62, 0xF1, 0xFD, 0x0A, 0x10, 0x08]  # xmm1{k2}, [rax]
MEM16 = [0x62, 0xF1, 0xFD, 0x8A, 0x10, 0x48, 0x01]  # {z} [rax+16]
SIB = [0x62, 0xB1, 0xFD, 0x0B, 0x10, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS = [0x62, 0xF1, 0xFD, 0x0A, 0x10, 0xC9]  # xmm1{k2}, xmm1

OLD = 0xBBBBBBBBBBBBBBBBAAAAAAAAAAAAAAAA
SRC = 0x7FF80000000000011122334455667788


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vmovupd", ("x", 1), ("x", 3), 2 << 12, 6, 16))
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
                # L'L 01/10/11, V'=0, pp none/F3/F2, W=0,
                # vvvv != 1111, m-mmmm 00/0F38/0F3A,
                # opcode 11 store, dest/src above xmm15,
                # legacy/REX before EVEX
                for raw in ([0x62, 0xF1, 0xFD, 0x08, 0x10, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x88, 0x10, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x1A, 0x10, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x1A, 0x10, 0x08],
                            [0x62, 0xF1, 0xFD, 0x2A, 0x10, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x4A, 0x10, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x6A, 0x10, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x02, 0x10, 0xCB],
                            [0x62, 0xF1, 0xFC, 0x0A, 0x10, 0xCB],
                            [0x62, 0xF1, 0xFE, 0x0A, 0x10, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x0A, 0x10, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x10, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0A, 0x10, 0xCB],
                            [0x62, 0xF0, 0xFD, 0x0A, 0x10, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x10, 0xCB],
                            [0x62, 0xF3, 0xFD, 0x0A, 0x10, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x0A, 0x11, 0xCB],
                            [0x62, 0xE1, 0xFD, 0x0A, 0x10, 0xCB],
                            [0x62, 0xB1, 0xFD, 0x0A, 0x10, 0xCB],
                            [0x66, 0x62, 0xF1, 0xFD, 0x0A, 0x10, 0xCB],
                            [0x48, 0x62, 0xF1, 0xFD, 0x0A, 0x10, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, base(), {1: OLD, 3: SRC}, k={2: 0x3})
                self.assertEqual(m.xmm[1], SRC)
                m = run(mod, base(), {1: OLD, 3: SRC}, k={2: 0x1})
                self.assertEqual(m.xmm[1], 0xBBBBBBBBBBBBBBBB1122334455667788)
                m = run(mod, base(z=1), {1: OLD, 3: SRC}, k={2: 0x1})
                self.assertEqual(m.xmm[1], 0x1122334455667788)
                m = run(mod, base(), {1: OLD, 3: SRC}, k={2: 0x2})
                self.assertEqual(m.xmm[1], 0x7FF8000000000001AAAAAAAAAAAAAAAA)
                m = run(mod, base(z=1), {1: OLD, 3: SRC}, k={2: 0x2})
                self.assertEqual(m.xmm[1], 0x7FF80000000000010000000000000000)
                m = run(mod, base(), {1: OLD, 3: SRC}, k={2: 0})
                self.assertEqual(m.xmm[1], OLD)
                m = run(mod, base(z=1), {1: OLD, 3: SRC}, k={2: 0xFC})
                self.assertEqual(m.xmm[1], 0)
                m = run(mod, base(), {1: OLD, 3: SRC}, k={2: 0xFD})
                self.assertEqual(m.xmm[1], 0xBBBBBBBBBBBBBBBB1122334455667788)
                m = run(mod, HIGH, {11: SRC})
                self.assertEqual(m.xmm[9], SRC)
                m = run(mod, MEM, {1: OLD}, {0: 0x1000}, {0x1000: SRC}, k={2: 0x2})
                self.assertEqual(m.xmm[1], 0x7FF8000000000001AAAAAAAAAAAAAAAA)
                m = run(mod, MEM16, {1: OLD}, {0: 0x1000},
                        {0x1000: OLD, 0x1010: SRC})
                self.assertEqual(m.xmm[1], SRC)
                m = run(mod, ALIAS, {1: 0x22222222222222221111111111111111},
                        k={2: 0x1})
                self.assertEqual(m.xmm[1], 0x22222222222222221111111111111111)


if __name__ == "__main__":
    unittest.main()
