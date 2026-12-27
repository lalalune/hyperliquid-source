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


# vmovntpd [rcx], xmm2 / [rcx+16], xmm2 (disp8 scaled by 16)
STORE_MEM = [0x62, 0xF1, 0xFD, 0x08, 0x2B, 0x11]
STORE_MEM16 = [0x62, 0xF1, 0xFD, 0x08, 0x2B, 0x51, 0x01]
# vmovntpd [rcx+r8], xmm2 (EVEX.X SIB index extension)
STORE_SIB = [0x62, 0xB1, 0xFD, 0x08, 0x2B, 0x14, 0x01]
# vmovntpd [rax], xmm11 and [rcx], xmm10 (high source registers)
HIGH11 = [0x62, 0x71, 0xFD, 0x08, 0x2B, 0x18]
HIGH10 = [0x62, 0x71, 0xFD, 0x08, 0x2B, 0x11]

# Native vector: bytes i*7+1 for i in 0..15 stored verbatim
SRC = sum(((i * 7 + 1) & 0xFF) << (8 * i) for i in range(16))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, STORE_MEM)
                self.assertEqual((row.op, row.a, row.b, row.size, row.width),
                                 ("vmovntpd", ("m", 1, None, 1, 0, False),
                                  ("x", 2), 6, 16))
                row = dec(mod, STORE_MEM16)
                self.assertEqual((row.a, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, STORE_SIB)
                self.assertEqual(row.a, ("m", 1, 8, 1, 0, False))
                row = dec(mod, HIGH11)
                self.assertEqual((row.a, row.b),
                                 (("m", 0, None, 1, 0, False), ("x", 11)))
                row = dec(mod, HIGH10)
                self.assertEqual(row.b, ("x", 10))
                # mod=3 register destination, writemask aaa=1
                # (masking unsupported for this store), EVEX.b
                # (no broadcast), z with aaa=0, pp none/F3/F2,
                # EVEX.W=0, m-mmmm 0F38/0F3A, EVEX.vvvv != 1111,
                # EVEX.V'=0 (all native #UD); L'L=01/10 (ymm/zmm)
                # and EVEX.R'=0 (source xmm16+) valid but
                # unsupported; other opcode, legacy prefix or REX
                # before EVEX (native #UD), VEX form (AVX encoding)
                for raw in ([0x62, 0xF1, 0xFD, 0x08, 0x2B, 0xD1],
                            [0x62, 0xF1, 0xFD, 0x09, 0x2B, 0x11],
                            [0x62, 0xF1, 0xFD, 0x18, 0x2B, 0x11],
                            [0x62, 0xF1, 0xFD, 0x88, 0x2B, 0x11],
                            [0x62, 0xF1, 0xFC, 0x08, 0x2B, 0x11],
                            [0x62, 0xF1, 0xFE, 0x08, 0x2B, 0x11],
                            [0x62, 0xF1, 0xFF, 0x08, 0x2B, 0x11],
                            [0x62, 0xF1, 0x7D, 0x08, 0x2B, 0x11],
                            [0x62, 0xF2, 0xFD, 0x08, 0x2B, 0x11],
                            [0x62, 0xF3, 0xFD, 0x08, 0x2B, 0x11],
                            [0x62, 0xF1, 0xED, 0x08, 0x2B, 0x11],
                            [0x62, 0xF1, 0xFD, 0x00, 0x2B, 0x11],
                            [0x62, 0xF1, 0xFD, 0x28, 0x2B, 0x11],
                            [0x62, 0xF1, 0xFD, 0x48, 0x2B, 0x11],
                            [0x62, 0xE1, 0xFD, 0x08, 0x2B, 0x11],
                            [0x62, 0xF1, 0xFD, 0x08, 0x00, 0x11],
                            [0x66, 0x62, 0xF1, 0xFD, 0x08, 0x2B, 0x11],
                            [0x48, 0x62, 0xF1, 0xFD, 0x08, 0x2B, 0x11],
                            [0xC5, 0xF9, 0x2B, 0x11]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                filler = sum(0xBB << (8 * i) for i in range(16))
                m = run(mod, STORE_MEM, {2: SRC}, {1: 0x1000},
                        {0x1000: filler, 0x1010: filler})
                self.assertEqual(m.memory.read(0x1000, 16), SRC)
                self.assertEqual(m.memory.bytes_at(0x1010, 4),
                                 b"\xbb\xbb\xbb\xbb")
                self.assertEqual(m.xmm[2], SRC)
                m = run(mod, STORE_MEM16, {2: SRC}, {1: 0x1000},
                        {0x1000: filler, 0x1010: filler})
                self.assertEqual(m.memory.read(0x1010, 16), SRC)
                self.assertEqual(m.memory.bytes_at(0x1000, 4),
                                 b"\xbb\xbb\xbb\xbb")
                m = run(mod, HIGH11, {11: SRC}, {0: 0x2000},
                        {0x2000: filler})
                self.assertEqual(m.memory.read(0x2000, 16), SRC)
                m = run(mod, STORE_SIB, {2: SRC}, {1: 0x1000, 8: 0x20},
                        {0x1020: filler})
                self.assertEqual(m.memory.read(0x1020, 16), SRC)


if __name__ == "__main__":
    unittest.main()
