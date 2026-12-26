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


CASES = {'vgf2p8mulb': [0x62, 0xF2, 0x6D, 0x08, 0xCF, 0xCB],
         'vgf2p8affineqb': [0x62, 0xF3, 0xED, 0x08, 0xCE, 0xCB, 0x5A],
         'vgf2p8affineinvqb': [0x62, 0xF3, 0xED, 0x08, 0xCF, 0xCB, 0x5A]}
SRC1 = int.from_bytes(bytes((i * 37 + 11) & 0xFF for i in range(16)),
                      "little")
SRC2 = int.from_bytes(bytes((i * 91 + 7) & 0xFF for i in range(16)),
                      "little")
# Expected bytes verified against the native GFNI
# instructions on a GFNI host.
EXPECTED = {
    'vgf2p8mulb': int.from_bytes(
        bytes.fromhex("318ece1c23c8c4799b44e7760dfc1111"), "little"),
    'vgf2p8affineqb': int.from_bytes(
        bytes.fromhex("0a0821beb296c50599fba076b44f0196"), "little"),
    'vgf2p8affineinvqb': int.from_bytes(
        bytes.fromhex("33a3950bbdf14956fb62d7ae50f4eefe"), "little"),
}


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3), 2))
                    self.assertEqual(
                        row.target,
                        None if op == "vgf2p8mulb" else 0x5A)
                    # L'L=01, writemask, zeroing, broadcast,
                    # V'=0, pp!=66, wrong W, R' extended,
                    # wrong map and X-extended register r/m
                    # are not this unmasked 128-bit form.
                    for bad in ([0x62, raw[1], raw[2], 0x28] + raw[4:],
                                [0x62, raw[1], raw[2], 0x09] + raw[4:],
                                [0x62, raw[1], raw[2], 0x88] + raw[4:],
                                [0x62, raw[1], raw[2], 0x18] + raw[4:],
                                [0x62, raw[1], raw[2], 0x00] + raw[4:],
                                [0x62, raw[1], raw[2] & 0xFC, 0x08]
                                + raw[4:],
                                [0x62, raw[1], raw[2] ^ 0x80, 0x08]
                                + raw[4:],
                                [0x62, raw[1] & 0xEF, raw[2], 0x08]
                                + raw[4:],
                                [0x62, (raw[1] & 0xFC) | 1, raw[2],
                                 0x08] + raw[4:],
                                [0x62, raw[1] & 0xBF, raw[2], 0x08]
                                + raw[4:]):
                        with self.assertRaises(mod.EvidenceError):
                            dec(mod, bad)
            with self.subTest(mod=mod.__name__):
                # Extended registers: xmm9, xmm10, xmm11.
                row = dec(mod, [0x62, 0x52, 0x2D, 0x08, 0xCF, 0xCB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10))
                # Memory SRC2 and EVEX disp8 scaled by 16.
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0xCF, 0x08])
                self.assertEqual(row.b[0], "m")
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0xCF,
                                0x48, 0x01])
                self.assertEqual(row.b, ("m", 0, None, 1, 16, False))
                # 0F38 CE is not a GFNI form here.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0xCE, 0xCB])

    def test_execute(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    m = run(mod, raw, {2: SRC1, 3: SRC2})
                    self.assertEqual(m.xmm[1], EXPECTED[op])
                    self.assertEqual(m.xmm[2], SRC1)
            with self.subTest(mod=mod.__name__):
                # Memory SRC2 via scaled disp8: [rax+16].
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0xCF,
                              0x48, 0x01],
                        {2: SRC1}, {0: 0x1000}, {0x1010: SRC2})
                self.assertEqual(m.xmm[1], EXPECTED['vgf2p8mulb'])
                # Extended registers.
                m = run(mod, [0x62, 0x52, 0x2D, 0x08, 0xCF, 0xCB],
                        {10: SRC1, 11: SRC2})
                self.assertEqual(m.xmm[9], EXPECTED['vgf2p8mulb'])
                # Zero SRC1: affine/inverse-affine give
                # imm8 in every byte (0 inverts to 0).
                for raw in (CASES['vgf2p8affineqb'],
                            CASES['vgf2p8affineinvqb']):
                    m = run(mod, raw, {2: 0, 3: 0})
                    self.assertEqual(
                        m.xmm[1],
                        int.from_bytes(bytes([0x5A] * 16), "little"))
                # Multiply by one in every byte is identity.
                m = run(mod, CASES['vgf2p8mulb'],
                        {2: SRC1,
                         3: int.from_bytes(bytes([1] * 16),
                                           "little")})
                self.assertEqual(m.xmm[1], SRC1)


if __name__ == "__main__":
    unittest.main()
