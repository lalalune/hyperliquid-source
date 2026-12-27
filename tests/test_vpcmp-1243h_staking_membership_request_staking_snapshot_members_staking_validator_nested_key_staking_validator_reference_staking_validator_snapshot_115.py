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



def pack(bits, lanes):
    value = 0
    for lane, item in enumerate(lanes):
        value |= (item & ((1 << bits) - 1)) << (bits * lane)
    return value


# Assembler-verified: vpcmpd/vpcmpq k1{k2}, xmm2, xmm3, imm
def raw_d(imm):
    return [0x62, 0xF3, 0x6D, 0x0A, 0x1F, 0xCB, imm]


def raw_q(imm):
    return [0x62, 0xF3, 0xED, 0x0A, 0x1F, 0xCB, imm]


# Native AVX512F/VL vectors.  d lanes low to high a=[5,-1,0,7],
# b=[5,0,0,-2]: eq=0101b, lt=0010b, le=0111b, false=0, neq=1010b,
# nlt=1101b, nle=1000b, true=1111b (bit per lane, lane 0 = LSB).
D_FULL = [0x5, 0x2, 0x7, 0x0, 0xA, 0xD, 0x8, 0xF]
# q lanes a=[-5,9], b=[-5,10]: eq=01b lt=10b le=11b false=0 neq=10b
# nlt=01b nle=0 true=11b.
Q_FULL = [0x1, 0x2, 0x3, 0x0, 0x2, 0x1, 0x0, 0x3]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for imm in range(8):
                with self.subTest(mod=mod.__name__, op="vpcmpd", imm=imm):
                    row = dec(mod, raw_d(imm))
                    self.assertEqual((row.op, row.size, row.a, row.b,
                                      row.width, row.cc),
                                     ("vpcmpd", 7, ("k", 1), ("x", 3), 16,
                                      2 | (2 << 8) | (imm << 16)))
                with self.subTest(mod=mod.__name__, op="vpcmpq", imm=imm):
                    row = dec(mod, raw_q(imm))
                    self.assertEqual((row.op, row.size, row.a, row.b,
                                      row.width, row.cc),
                                     ("vpcmpq", 7, ("k", 1), ("x", 3), 16,
                                      2 | (2 << 8) | (imm << 16)))
            with self.subTest(mod=mod.__name__, op="forms"):
                # vpcmpd k7{k6}, xmm15, xmm14, 7
                row = dec(mod, [0x62, 0xD3, 0x05, 0x0E, 0x1F, 0xFE, 0x07])
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpcmpd", ("k", 7), ("x", 14),
                                  15 | (6 << 8) | (7 << 16)))
                # vpcmpd k1{k2}, xmm2, xmm8, 0 (EVEX.B extends r/m)
                row = dec(mod, [0x62, 0xD3, 0x6D, 0x0A, 0x1F, 0xC8, 0x00])
                self.assertEqual(row.b, ("x", 8))
                # vpcmpd k1{k2}, xmm2, [rax+16], 3: disp8 scaled by 16
                row = dec(mod, [0x62, 0xF3, 0x6D, 0x0A, 0x1F, 0x48, 0x01,
                                0x03])
                self.assertEqual((row.size, row.b, row.cc),
                                 (8, ("m", 0, None, 1, 16, False),
                                  2 | (2 << 8) | (3 << 16)))
                # vpcmpd k1{k2}, xmm2, [r8+rcx*4+32], 7 (SIB)
                row = dec(mod, [0x62, 0xD3, 0x6D, 0x0A, 0x1F, 0x4C, 0x88,
                                0x02, 0x07])
                self.assertEqual((row.size, row.b),
                                 (9, ("m", 8, 1, 4, 32, False)))
                # vpcmpq k2{k3}, xmm4, [rip+16], 2: disp32 unscaled,
                # RIP is after the imm8 (va=0, size=11, disp=16)
                row = dec(mod, [0x62, 0xF3, 0xDD, 0x0B, 0x1F, 0x15, 0x10,
                                0x00, 0x00, 0x00, 0x02])
                self.assertEqual((row.op, row.size, row.a, row.b),
                                 ("vpcmpq", 11, ("k", 2),
                                  ("m", None, None, 1, 27, False)))
                # Rejected / out of scope: aaa=0 unmasked, z=1 (#UD),
                # R=0 or R'=0 k-dest extension (#UD), b=1 mod=3 (#UD),
                # L'L=01/10, V'=0 (src1 xmm18), pp!=66, mm!=11,
                # wrong opcode, src2 xmm16/xmm24, legacy 66 prefix.
                for raw in ([0x62, 0xF3, 0x6D, 0x08, 0x1F, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x8A, 0x1F, 0xCB, 0x00],
                            [0x62, 0x73, 0x6D, 0x0A, 0x1F, 0xCB, 0x00],
                            [0x62, 0xE3, 0x6D, 0x0A, 0x1F, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x1A, 0x1F, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x2A, 0x1F, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x4A, 0x1F, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x02, 0x1F, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6C, 0x0A, 0x1F, 0xCB, 0x00],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x1F, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x1E, 0xCB, 0x00],
                            [0x62, 0xB3, 0x6D, 0x0A, 0x1F, 0xC8, 0x00],
                            [0x62, 0x93, 0x6D, 0x0A, 0x1F, 0xC8, 0x00],
                            [0x66, 0x62, 0xF3, 0x6D, 0x0A, 0x1F, 0xCB,
                             0x00]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            a_d = pack(32, [5, -1, 0, 7])
            b_d = pack(32, [5, 0, 0, -2])
            a_q = pack(64, [-5, 9])
            b_q = pack(64, [-5, 10])
            for imm in range(8):
                with self.subTest(mod=mod.__name__, op="vpcmpd", imm=imm):
                    # Full writemask; old dest all-ones must not leak
                    # bits above the 4 lanes.
                    m = run(mod, raw_d(imm), {2: a_d, 3: b_d},
                            k={1: 0xFFFF, 2: 0xF})
                    self.assertEqual(m.k[1], D_FULL[imm])
                    # Writemask ANDs the result (no merging of old
                    # dest): mask 0101b / 1010b with old dest ffff.
                    m = run(mod, raw_d(imm), {2: a_d, 3: b_d},
                            k={1: 0xFFFF, 2: 0x5})
                    self.assertEqual(m.k[1], D_FULL[imm] & 0x5)
                    m = run(mod, raw_d(imm), {2: a_d, 3: b_d},
                            k={1: 0xFFFF, 2: 0xA})
                    self.assertEqual(m.k[1], D_FULL[imm] & 0xA)
                with self.subTest(mod=mod.__name__, op="vpcmpq", imm=imm):
                    m = run(mod, raw_q(imm), {2: a_q, 3: b_q},
                            k={1: 0xFFFF, 2: 0x3})
                    self.assertEqual(m.k[1], Q_FULL[imm])
                    m = run(mod, raw_q(imm), {2: a_q, 3: b_q},
                            k={1: 0xFFFF, 2: 0x1})
                    self.assertEqual(m.k[1], Q_FULL[imm] & 0x1)
                    m = run(mod, raw_q(imm), {2: a_q, 3: b_q},
                            k={1: 0xFFFF, 2: 0x2})
                    self.assertEqual(m.k[1], Q_FULL[imm] & 0x2)
            with self.subTest(mod=mod.__name__, op="imm-high-bits"):
                # imm[7:3] ignored natively: 0x08=eq, 0xF9=lt, 0xFF=true
                for imm, want in ((0x08, 0x5), (0xF9, 0x2), (0xFF, 0xF)):
                    m = run(mod, raw_d(imm), {2: a_d, 3: b_d}, k={2: 0xF})
                    self.assertEqual(m.k[1], want)
            with self.subTest(mod=mod.__name__, op="signed-extremes"):
                a = pack(32, [-2 ** 31, 2 ** 31 - 1, -1, 0])
                b = pack(32, [1, -1, 0, 0])
                m = run(mod, raw_d(1), {2: a, 3: b}, k={2: 0xF})
                self.assertEqual(m.k[1], 0x5)   # lt lanes 0 and 2
                m = run(mod, raw_d(2), {2: a, 3: b}, k={2: 0xF})
                self.assertEqual(m.k[1], 0xD)   # le lanes 0, 2, 3
            with self.subTest(mod=mod.__name__, op="dest-alias-mask"):
                # vpcmpd k2{k2}, xmm2, xmm3, 0: mask read before write
                raw = [0x62, 0xF3, 0x6D, 0x0A, 0x1F, 0xD3, 0x00]
                m = run(mod, raw, {2: a_d, 3: b_d}, k={2: 0xA})
                self.assertEqual(m.k[2], 0x0)
                m = run(mod, raw, {2: a_d, 3: b_d}, k={2: 0xF})
                self.assertEqual(m.k[2], 0x5)
            with self.subTest(mod=mod.__name__, op="memory"):
                # vpcmpd k1{k2}, xmm2, [rax+16], 1 (lt)
                raw = [0x62, 0xF3, 0x6D, 0x0A, 0x1F, 0x48, 0x01, 0x01]
                m = run(mod, raw, {2: a_d}, regs={0: 0x1000},
                        mem={0x1010: b_d}, k={1: 0xFFFF, 2: 0xF})
                self.assertEqual(m.k[1], 0x2)
                # vpcmpd k1{k2}, xmm2, [r8+rcx*4+32], 7 (true), mask 5
                raw = [0x62, 0xD3, 0x6D, 0x0A, 0x1F, 0x4C, 0x88, 0x02,
                       0x07]
                m = run(mod, raw, {2: a_d}, regs={8: 0x1000, 1: 0x40},
                        mem={0x1120: b_d}, k={1: 0xFFFF, 2: 0x5})
                self.assertEqual(m.k[1], 0x5)


if __name__ == "__main__":
    unittest.main()
