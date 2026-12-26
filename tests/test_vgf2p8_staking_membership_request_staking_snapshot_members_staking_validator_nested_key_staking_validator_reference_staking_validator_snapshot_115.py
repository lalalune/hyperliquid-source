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


# dest xmm1, data xmm2 (vvvv), r/m xmm3
CASES = {'vgf2p8mulb': [0xC4, 0xE2, 0x69, 0xCF, 0xCB],
         'vgf2p8affineqb': [0xC4, 0xE3, 0xE9, 0xCE, 0xCB, 0x63],
         'vgf2p8affineinvqb': [0xC4, 0xE3, 0xE9, 0xCF, 0xCB, 0x63]}
AES_MATRIX = 0xF1E3C78F1F3E7CF8
IDENT_MATRIX = 0x0102040810204080


def pack(bs):
    return sum(b << (8 * i) for i, b in enumerate(bs))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 1))
                    self.assertEqual(row.b, ("x", 3))
                    self.assertEqual(row.cc, 2)
                    self.assertEqual(row.target,
                                     None if op == "vgf2p8mulb" else 0x63)
                    self.assertEqual(row.size, len(raw))
                    # L=1 (256-bit) is not this 128-bit form.
                    bad = raw[:]; bad[2] |= 0x04
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, bad)
                    # VEX.W is fixed: 0 for mulb, 1 for affine.
                    bad = raw[:]; bad[2] ^= 0x80
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, bad)
                    # pp must be 66 (01).
                    bad = raw[:]; bad[2] = (bad[2] & ~3) | 2
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, bad)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0xC4, 0x42, 0x29, 0xCF, 0xCB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10))
                row = dec(mod, [0xC4, 0x43, 0xA9, 0xCF, 0xCB, 0xA5])
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.target),
                                 ("vgf2p8affineinvqb", ("x", 9),
                                  ("x", 11), 10, 0xA5))
                row = dec(mod, [0xC4, 0xE2, 0x69, 0xCF, 0x08])
                self.assertEqual(row.b[0], "m")
                row = dec(mod, [0xC4, 0xE3, 0xE9, 0xCE, 0x08, 0x5A])
                self.assertEqual((row.b[0], row.target), ("m", 0x5A))

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # GF(2^8) multiply: 0x57*0x83=0xc1 (AES example),
                # times 1 identity, times 0 zero, xtime 0x80->0x1b.
                m = run(mod, CASES["vgf2p8mulb"],
                        {2: pack([0x57] * 16), 3: pack([0x83] * 16)})
                self.assertEqual(m.xmm[1], pack([0xC1] * 16))
                m = run(mod, CASES["vgf2p8mulb"],
                        {2: pack([0x80, 0x53, 0xFF] + [0] * 13),
                         3: pack([0x02, 0x01, 0x00] + [0xFF] * 13)})
                self.assertEqual(m.xmm[1] & 0xFFFFFF,
                                 pack([0x1B, 0x53, 0x00]))
                # Affine with identity matrix XORs imm8 only.
                ident = IDENT_MATRIX | IDENT_MATRIX << 64
                m = run(mod, [0xC4, 0xE3, 0xE9, 0xCE, 0xCB, 0x0F],
                        {2: pack([0xA5] * 16), 3: ident})
                self.assertEqual(m.xmm[1], pack([0xAA] * 16))
                # Per-quadword matrices: low identity, high zero
                # matrix (output is just imm8 in the high half).
                m = run(mod, [0xC4, 0xE3, 0xE9, 0xCE, 0xCB, 0x5A],
                        {2: pack([0xFF] * 16), 3: IDENT_MATRIX})
                self.assertEqual(m.xmm[1],
                                 pack([0xA5] * 8 + [0x5A] * 8))
                # Affine-inverse with the AES matrix and imm8
                # 0x63 is the AES S-box: 0x53->0xed, 0x00->0x63.
                aes = AES_MATRIX | AES_MATRIX << 64
                m = run(mod, CASES["vgf2p8affineinvqb"],
                        {2: pack([0x53, 0x00] + [0x53] * 14), 3: aes})
                self.assertEqual(m.xmm[1],
                                 pack([0xED, 0x63] + [0xED] * 14))
                # Memory r/m: multiplicand and matrix forms.
                m = run(mod, [0xC4, 0xE2, 0x69, 0xCF, 0x08],
                        {2: pack([0x57] * 16)}, {0: 0x1000},
                        {0x1000: pack([0x83] * 16)})
                self.assertEqual(m.xmm[1], pack([0xC1] * 16))
                m = run(mod, [0xC4, 0xE3, 0xE9, 0xCE, 0x08, 0x0F],
                        {2: pack([0xA5] * 16)}, {0: 0x1000},
                        {0x1000: ident})
                self.assertEqual(m.xmm[1], pack([0xAA] * 16))
                # Destination aliasing the data operand.
                m = run(mod, [0xC4, 0xE2, 0x69, 0xCF, 0xD3],
                        {2: pack([0x57] * 16), 3: pack([0x83] * 16)})
                self.assertEqual(m.xmm[2], pack([0xC1] * 16))

if __name__ == "__main__":
    unittest.main()
