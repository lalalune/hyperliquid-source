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
    machine.k = [0xFFFF] * 8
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
        machine.memory.write(addr, 64, value)
    machine.step(dec(mod, raw))
    return machine


SRC = sum((0x1111111100000000 + i * 0x0101010101010101) << (64 * i) for i in range(8))
SRC2 = sum((0xA5A5A5A500000000 + i * 0x1111111111111111) << (64 * i) for i in range(8))
OLD = sum((0xDEADBEEFCAFEBABE + i) << (64 * i) for i in range(8))


def enc(w=0, ll=1, z=0, aaa=2):
    # dest ymm/zmm1{k}, src1 ymm/zmm2, src2 ymm/zmm3
    return [0x62, 0xF2, 0xED if w else 0x6D,
            (z << 7) | (ll << 5) | 0x08 | aaa, 0x65, 0xCB]


def model(w, ll, z, mask):
    width = 256 if ll == 1 else 512
    lane_bits = 64 if w else 32
    result = 0
    for lane in range(width // lane_bits):
        if mask >> lane & 1:
            src = SRC2 >> (lane_bits * lane) & ((1 << lane_bits) - 1)
        elif z:
            src = 0
        else:
            src = SRC >> (lane_bits * lane) & ((1 << lane_bits) - 1)
        result |= src << (lane_bits * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, enc())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vblendmps", ("x", 1), ("x", 3),
                                  2 | 2 << 4 | 1 << 8, 6, 32))
                row = dec(mod, enc(w=1, ll=2, z=1, aaa=7))
                self.assertEqual((row.op, row.cc, row.width),
                                 ("vblendmpd", 2 | 7 << 4 | 0x80 | 2 << 8 | 1 << 11, 64))
                # high ymm9{k7}, ymm10, ymm11
                row = dec(mod, [0x62, 0x52, 0x2D, 0x2F, 0x65, 0xCB])
                self.assertEqual((row.a, row.b, row.cc & 0x0F),
                                 (("x", 9), ("x", 11), 10))
                # zmm15{k1}, zmm14, zmm13
                row = dec(mod, [0x62, 0x52, 0x8D, 0x49, 0x65, 0xFD])
                self.assertEqual((row.a, row.b, row.cc & 0x0F),
                                 (("x", 15), ("x", 13), 14))
                # EVEX.X ignored in register form (native)
                row = dec(mod, [0x62, 0xB2, 0x6D, 0x2A, 0x65, 0xCB])
                self.assertEqual((row.a, row.b), (("x", 1), ("x", 3)))
                for raw in ([0x62, 0xF2, 0x6D, 0x28, 0x65, 0xCB],  # aaa=0 unmasked separate
                            [0x62, 0xF2, 0x6D, 0xA8, 0x65, 0xCB],  # z aaa=0 #UD
                            [0x62, 0xF2, 0x6D, 0x0A, 0x65, 0xCB],  # L'L=00 128 separate
                            [0x62, 0xF2, 0x6D, 0x6A, 0x65, 0xCB],  # L'L=11 #UD
                            [0x62, 0xF2, 0x6D, 0x3A, 0x65, 0xCB],  # b=1 register #UD
                            [0x62, 0xF2, 0x6D, 0x2A, 0x65, 0x08],  # memory src separate
                            [0x62, 0xF2, 0x6D, 0x22, 0x65, 0xCB],  # V'=0
                            [0x62, 0xE2, 0x6D, 0x2A, 0x65, 0xCB],  # R'=0 dest16+ separate
                            [0x62, 0xF2, 0x6C, 0x2A, 0x65, 0xCB],  # pp=00 #UD
                            [0x62, 0xF2, 0x69, 0x2A, 0x65, 0xCB],  # U=0 #UD
                            [0x62, 0xF1, 0x6D, 0x2A, 0x65, 0xCB],  # m-mmmm=0F
                            [0x62, 0xF6, 0x6D, 0x2A, 0x65, 0xCB],  # reserved P0 #UD
                            [0x62, 0xF2, 0x6D, 0x2A, 0x64, 0xCB],  # other opcode
                            [0x66, 0x62, 0xF2, 0x6D, 0x2A, 0x65, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x2A, 0x65, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for w in (0, 1):
                    for ll in (1, 2):
                        for z in (0, 1):
                            for mask in (0, 0x1234, 0x5A5A, 0xFFFF):
                                m = run(mod, enc(w, ll, z), {1: OLD, 2: SRC, 3: SRC2},
                                        k={2: mask})
                                self.assertEqual(m.xmm[1], model(w, ll, z, mask),
                                                 (w, ll, z, hex(mask)))
                                self.assertEqual(m.xmm[2], SRC)
                                self.assertEqual(m.xmm[3], SRC2)
                # aliasing dest == src1 and dest == src2, k7
                m = run(mod, [0x62, 0xF2, 0x75, 0x2F, 0x65, 0xCB],
                        {1: SRC, 3: SRC2}, k={7: 0xA5})
                want = 0
                for lane in range(8):
                    src = SRC2 >> (32 * lane) & 0xFFFFFFFF if 0xA5 >> lane & 1 else SRC >> (32 * lane) & 0xFFFFFFFF
                    want |= src << (32 * lane)
                self.assertEqual(m.xmm[1], want)
                m = run(mod, [0x62, 0xF2, 0x6D, 0x2F, 0x65, 0xC9],
                        {1: SRC2, 2: SRC}, k={7: 0x3C})
                want = 0
                for lane in range(8):
                    src = SRC2 >> (32 * lane) & 0xFFFFFFFF if 0x3C >> lane & 1 else SRC >> (32 * lane) & 0xFFFFFFFF
                    want |= src << (32 * lane)
                self.assertEqual(m.xmm[1], want)


if __name__ == "__main__":
    unittest.main()

