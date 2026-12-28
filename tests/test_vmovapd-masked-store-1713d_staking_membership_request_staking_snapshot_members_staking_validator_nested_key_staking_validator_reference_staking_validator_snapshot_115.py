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



# vmovapd [rax]{k2}, xmm3 (writemask only, no z)
def base():
    return [0x62, 0xF1, 0xFD, 0x0A, 0x29, 0x18]


HIGH = [0x62, 0x71, 0xFD, 0x0F, 0x29, 0x18]  # [rax]{k7}, xmm11
MEM16 = [0x62, 0xF1, 0xFD, 0x0A, 0x29, 0x58, 0x01]  # [rax+16]{k2}
SIB = [0x62, 0xB1, 0xFD, 0x0B, 0x29, 0x1C, 0x01]  # [rcx+r8]{k3}

OLD = 0xBBBBBBBBBBBBBBBBAAAAAAAAAAAAAAAA
SRC = 0x7FF80000000000011122334455667788


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vmovapd_store", ("m", 0, None, 1, 0, False),
                                  ("x", 3), 2 << 12, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("m", 0, None, 1, 0, False), ("x", 11), 7 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.a, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 << 12, 7))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), ("x", 3), 3 << 12))
                # unmasked, z with/without mask, EVEX.b,
                # L'L 01/10/11, V'=0, pp none/F3/F2, W=0,
                # vvvv != 1111, m-mmmm 00/0F38/0F3A,
                # opcode 28 load, register destination,
                # source above xmm15, legacy/REX before EVEX
                for raw in ([0x62, 0xF1, 0xFD, 0x08, 0x29, 0x18],
                            [0x62, 0xF1, 0xFD, 0x8A, 0x29, 0x18],
                            [0x62, 0xF1, 0xFD, 0x88, 0x29, 0x18],
                            [0x62, 0xF1, 0xFD, 0x1A, 0x29, 0x18],
                            [0x62, 0xF1, 0xFD, 0x2A, 0x29, 0x18],
                            [0x62, 0xF1, 0xFD, 0x4A, 0x29, 0x18],
                            [0x62, 0xF1, 0xFD, 0x6A, 0x29, 0x18],
                            [0x62, 0xF1, 0xFD, 0x02, 0x29, 0x18],
                            [0x62, 0xF1, 0xFC, 0x0A, 0x29, 0x18],
                            [0x62, 0xF1, 0xFE, 0x0A, 0x29, 0x18],
                            [0x62, 0xF1, 0xFF, 0x0A, 0x29, 0x18],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x29, 0x18],
                            [0x62, 0xF1, 0xED, 0x0A, 0x29, 0x18],
                            [0x62, 0xF0, 0xFD, 0x0A, 0x29, 0x18],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x29, 0x18],
                            [0x62, 0xF3, 0xFD, 0x0A, 0x29, 0x18],
                            [0x62, 0xF1, 0xFD, 0x0A, 0x28, 0x08],
                            [0x62, 0xF1, 0xFD, 0x0A, 0x29, 0xCB],
                            [0x62, 0xE1, 0xFD, 0x0A, 0x29, 0x18],
                            [0x66, 0x62, 0xF1, 0xFD, 0x0A, 0x29, 0x18],
                            [0x48, 0x62, 0xF1, 0xFD, 0x0A, 0x29, 0x18]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                def stored(raw, xmm, regs=None, mem=None, k=None):
                    m = run(mod, raw, xmm, regs or {0: 0x1000},
                            mem if mem is not None else {0x1000: OLD}, k=k)
                    return m.memory.read(0x1000, 16)
                self.assertEqual(stored(base(), {3: SRC}, k={2: 0x3}), SRC)
                self.assertEqual(stored(base(), {3: SRC}, k={2: 0x1}),
                                 0xBBBBBBBBBBBBBBBB1122334455667788)
                self.assertEqual(stored(base(), {3: SRC}, k={2: 0x2}),
                                 0x7FF8000000000001AAAAAAAAAAAAAAAA)
                self.assertEqual(stored(base(), {3: SRC}, k={2: 0}), OLD)
                self.assertEqual(stored(base(), {3: SRC}, k={2: 0xFC}), OLD)
                self.assertEqual(stored(base(), {3: SRC}, k={2: 0xFD}),
                                 0xBBBBBBBBBBBBBBBB1122334455667788)
                self.assertEqual(stored(HIGH, {11: SRC}), SRC)
                m = run(mod, MEM16, {3: SRC}, {0: 0x1000},
                        {0x1000: OLD, 0x1010: OLD}, k={2: 0x1})
                self.assertEqual(m.memory.read(0x1000, 16), OLD)
                self.assertEqual(m.memory.read(0x1010, 16),
                                 0xBBBBBBBBBBBBBBBB1122334455667788)
                self.assertEqual(stored(SIB, {3: SRC}, {1: 0x0FF0, 8: 0x10},
                                        k={3: 0x2}),
                                 0x7FF8000000000001AAAAAAAAAAAAAAAA)


if __name__ == "__main__":
    unittest.main()
