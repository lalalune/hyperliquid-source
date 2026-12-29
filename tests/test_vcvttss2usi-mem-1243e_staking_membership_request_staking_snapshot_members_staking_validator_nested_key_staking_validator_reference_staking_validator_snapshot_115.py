import pathlib
import struct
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
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# vcvttss2usi eax, [rcx] (W0) / rax, [rcx+4] (W1, disp8=1 scaled by 4)
MEM = [0x62, 0xF1, 0x7E, 0x08, 0x78, 0x01]
MEM4 = [0x62, 0xF1, 0xFE, 0x08, 0x78, 0x41, 0x01]
MEMNEG = [0x62, 0xF1, 0x7E, 0x08, 0x78, 0x41, 0xFF]
# vcvttss2usi r11d, [rcx+r8] (EVEX.R dest, EVEX.X SIB index)
SIB = [0x62, 0x31, 0x7E, 0x08, 0x78, 0x1C, 0x01]
DEST = 0xFFFFFFFFFFFFFFFF


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, MEM)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vcvttss2usi", ("r", 0), ("m", 1, None, 1, 0, False), None, 6, 4))
                row = dec(mod, MEM4)
                self.assertEqual((row.b, row.size, row.width),
                                 (("m", 1, None, 1, 4, False), 7, 8))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.b, ("m", 1, None, 1, -4, False))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.b, row.width),
                                 (("r", 11), ("m", 1, 8, 1, 0, False), 4))
                # register source (separate variant), writemask/z
                # and EVEX.b memory form and L'L=11 and EVEX.V'=0
                # and EVEX.vvvv != 1111 and EVEX.R'=0 (native #UD),
                # L'L=01/10 (native-valid, ignored), pp 66/F2/none,
                # m-mmmm 0F38/00/0F3A, opcode 79, reserved bits
                # incl. EVEX.U=0, legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF1, 0x7E, 0x08, 0x78, 0xC2],
                            [0x62, 0xF1, 0x7E, 0x09, 0x78, 0x01],
                            [0x62, 0xF1, 0x7E, 0x88, 0x78, 0x01],
                            [0x62, 0xF1, 0x7E, 0x18, 0x78, 0x01],
                            [0x62, 0xF1, 0x7E, 0x28, 0x78, 0x01],
                            [0x62, 0xF1, 0x7E, 0x48, 0x78, 0x01],
                            [0x62, 0xF1, 0x7E, 0x68, 0x78, 0x01],
                            [0x62, 0xF1, 0x7E, 0x00, 0x78, 0x01],
                            [0x62, 0xF1, 0x6E, 0x08, 0x78, 0x01],
                            [0x62, 0xE1, 0x7E, 0x08, 0x78, 0x09],
                            [0x62, 0xF1, 0x7D, 0x08, 0x78, 0x01],
                            [0x62, 0xF1, 0x7F, 0x08, 0x78, 0x01],
                            [0x62, 0xF1, 0x7C, 0x08, 0x78, 0x01],
                            [0x62, 0xF2, 0x7E, 0x08, 0x78, 0x01],
                            [0x62, 0xF0, 0x7E, 0x08, 0x78, 0x01],
                            [0x62, 0xF3, 0x7E, 0x08, 0x78, 0x01],
                            [0x62, 0xF1, 0x7E, 0x08, 0x79, 0x01],
                            [0x62, 0xF5, 0x7E, 0x08, 0x78, 0x01],
                            [0x62, 0xF9, 0x7E, 0x08, 0x78, 0x01],
                            [0x62, 0xF1, 0x7A, 0x08, 0x78, 0x01],
                            [0x66, 0x62, 0xF1, 0x7E, 0x08, 0x78, 0x01],
                            [0x48, 0x62, 0xF1, 0x7E, 0x08, 0x78, 0x01]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Native W=0 vectors from mem32, dest preset
                # all-ones (W=0 zero-extends): truncation,
                # -0.9 to valid 0, -1.0 to all-ones indefinite,
                # max valid single below 2**32, 2**32, NaN
                # and infinity indefinite, subnormal to 0.
                for src, want in ((0x4079999A, 3), (0xBF666666, 0),
                                  (0xBF800000, 0xFFFFFFFF),
                                  (0x00000000, 0), (0x80000000, 0),
                                  (0x4F7FFFFF, 0xFFFFFF00),
                                  (0x4F800000, 0xFFFFFFFF),
                                  (0x4F000000, 0x80000000),
                                  (0x7F800000, 0xFFFFFFFF),
                                  (0xFF800000, 0xFFFFFFFF),
                                  (0x7FC00000, 0xFFFFFFFF),
                                  (0x7F800001, 0xFFFFFFFF),
                                  (0x00000001, 0),
                                  (0x47F12060, 123456)):
                    m = run(mod, MEM, {}, regs={0: DEST, 1: 0x1000},
                            mem={0x1000: src})
                    self.assertEqual(m.regs[0], want, hex(src))
                # W=1 at [rcx+4]: disp8 scaled by 4 reads the
                # second dword; 2**32 and max valid below
                # 2**64 valid, 2**64 and -1.0 indefinite.
                for src, want in ((0x4079999A, 3),
                                  (0x4F800000, 0x100000000),
                                  (0x5F7FFFFF, 0xFFFFFF0000000000),
                                  (0x5F800000, 0xFFFFFFFFFFFFFFFF),
                                  (0xBF800000, 0xFFFFFFFFFFFFFFFF),
                                  (0x7FC00000, 0xFFFFFFFFFFFFFFFF)):
                    m = run(mod, MEM4, {}, regs={0: DEST, 1: 0x1000},
                            mem={0x1000: 0x4079999A | (src << 32)})
                    self.assertEqual(m.regs[0], want, hex(src))
                m = run(mod, SIB, {}, regs={11: DEST, 1: 0x1000, 8: 8},
                        mem={0x1008: 0x47F12060})
                self.assertEqual(m.regs[11], 123456)
                m = run(mod, MEM, {}, regs={0: DEST, 1: 0x1000},
                        mem={0x1000: 0x4079999A})
                m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
                m.step(dec(mod, MEM))
                self.assertTrue(m.cf and m.zf and m.sf and
                                m.of and m.pf and m.af)


if __name__ == "__main__":
    unittest.main()
