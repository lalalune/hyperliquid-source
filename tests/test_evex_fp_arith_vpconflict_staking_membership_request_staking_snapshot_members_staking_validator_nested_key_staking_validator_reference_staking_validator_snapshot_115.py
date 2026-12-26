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


CASES = {
    'vaddps': [0x62, 0xF1, 0x6C, 0x08, 0x58, 0xCB],
    'vaddpd': [0x62, 0xF1, 0xED, 0x08, 0x58, 0xCB],
    'vsubps': [0x62, 0xF1, 0x6C, 0x08, 0x5C, 0xCB],
    'vsubpd': [0x62, 0xF1, 0xED, 0x08, 0x5C, 0xCB],
    'vmulps': [0x62, 0xF1, 0x6C, 0x08, 0x59, 0xCB],
    'vmulpd': [0x62, 0xF1, 0xED, 0x08, 0x59, 0xCB],
    'vdivps': [0x62, 0xF1, 0x6C, 0x08, 0x5E, 0xCB],
    'vdivpd': [0x62, 0xF1, 0xED, 0x08, 0x5E, 0xCB],
    'vmaxps': [0x62, 0xF1, 0x6C, 0x08, 0x5F, 0xCB],
    'vmaxpd': [0x62, 0xF1, 0xED, 0x08, 0x5F, 0xCB],
    'vminps': [0x62, 0xF1, 0x6C, 0x08, 0x5D, 0xCB],
    'vminpd': [0x62, 0xF1, 0xED, 0x08, 0x5D, 0xCB],
    'vpconflictd': [0x62, 0xF2, 0x7D, 0x08, 0xC4, 0xCA],
    'vpconflictq': [0x62, 0xF2, 0xFD, 0x08, 0xC4, 0xCA],
}


def pack_ps(values):
    out = 0
    for i, value in enumerate(values):
        out |= struct.unpack("<I", struct.pack("<f", value))[0] << (32 * i)
    return out


def pack_pd(values):
    out = 0
    for i, value in enumerate(values):
        out |= struct.unpack("<Q", struct.pack("<d", value))[0] << (64 * i)
    return out


PS1 = pack_ps([1.0, 2.0, 3.0, 4.0])
PS2 = pack_ps([10.0, 20.0, 30.0, 40.0])
PD1 = pack_pd([1.5, -2.5])
PD2 = pack_pd([10.0, 0.5])
EXPECTED = {
    'vaddps': pack_ps([11.0, 22.0, 33.0, 44.0]),
    'vsubps': pack_ps([-9.0, -18.0, -27.0, -36.0]),
    'vmulps': pack_ps([10.0, 40.0, 90.0, 160.0]),
    'vdivps': pack_ps([0.1, 0.1, 0.1, 0.1]),
    'vmaxps': PS2,
    'vminps': PS1,
    'vaddpd': pack_pd([11.5, -2.0]),
    'vsubpd': pack_pd([-8.5, -3.0]),
    'vmulpd': pack_pd([15.0, -1.25]),
    'vdivpd': pack_pd([0.15, -5.0]),
    'vmaxpd': PD2,
    'vminpd': PD1,
}


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual(row.a, ("x", 1))
                    if op.startswith("vpconflict"):
                        self.assertEqual(row.b, ("x", 2))
                        self.assertIsNone(row.cc)
                    else:
                        self.assertEqual(row.b, ("x", 3))
                        self.assertEqual(row.cc, 2)
                    # L'L=01, writemask, zeroing, broadcast,
                    # V'=0, R'-extended dest, X-extended
                    # register r/m and wrong map are not
                    # this unmasked form.
                    bad = [[0x62, raw[1], raw[2], 0x28] + raw[4:],
                           [0x62, raw[1], raw[2], 0x09] + raw[4:],
                           [0x62, raw[1], raw[2], 0x88] + raw[4:],
                           [0x62, raw[1], raw[2], 0x18] + raw[4:],
                           [0x62, raw[1], raw[2], 0x00] + raw[4:],
                           [0x62, raw[1] & 0xEF, raw[2], 0x08]
                           + raw[4:],
                           [0x62, raw[1] & 0xBF, raw[2], 0x08]
                           + raw[4:],
                           [0x62, (raw[1] & 0xFC)
                            | (2 if raw[1] & 3 == 1 else 1),
                            raw[2], 0x08] + raw[4:]]
                    if op.startswith("vpconflict"):
                        # pp!=66 and vvvv!=1111 rejected.
                        bad += [[0x62, raw[1], raw[2] & 0xFC,
                                 0x08] + raw[4:],
                                [0x62, raw[1], raw[2] ^ 0x08,
                                 0x08] + raw[4:]]
                    elif op.endswith("ps"):
                        # pp=66 with W=0 is not vaddps form.
                        bad += [[0x62, raw[1], raw[2] | 0x01,
                                 0x08] + raw[4:]]
                    else:
                        # pp=00 with W=1 is not vaddpd form.
                        bad += [[0x62, raw[1], raw[2] & 0xFE,
                                 0x08] + raw[4:]]
                    for item in bad:
                        with self.assertRaises(mod.EvidenceError):
                            dec(mod, item)
            with self.subTest(mod=mod.__name__):
                # Extended registers and scaled disp8.
                row = dec(mod, [0x62, 0x51, 0x2C, 0x08, 0x58, 0xCB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10))
                row = dec(mod, [0x62, 0x52, 0x7D, 0x08, 0xC4, 0xCB])
                self.assertEqual((row.a, row.b),
                                 (("x", 9), ("x", 11)))
                row = dec(mod, [0x62, 0xF1, 0x6C, 0x08, 0x58,
                                0x48, 0x01])
                self.assertEqual(row.b, ("m", 0, None, 1, 16, False))
                row = dec(mod, [0x62, 0xF2, 0x7D, 0x08, 0xC4,
                                0x48, 0x01])
                self.assertEqual(row.b, ("m", 0, None, 1, 16, False))

    def test_execute(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    if op == 'vpconflictd':
                        src = 7 | 7 << 32 | 9 << 64 | 7 << 96
                        m = run(mod, raw, {1: 0xDEAD, 2: src})
                        self.assertEqual(m.xmm[1],
                                         0 | 1 << 32 | 0 << 64 | 3 << 96)
                    elif op == 'vpconflictq':
                        m = run(mod, raw, {1: 0xDEAD,
                                           2: 5 | 5 << 64})
                        self.assertEqual(m.xmm[1], 1 << 64)
                    elif op.endswith("ps"):
                        m = run(mod, raw, {1: 0xDEAD, 2: PS1, 3: PS2})
                        self.assertEqual(m.xmm[1], EXPECTED[op])
                    else:
                        m = run(mod, raw, {1: 0xDEAD, 2: PD1, 3: PD2})
                        self.assertEqual(m.xmm[1], EXPECTED[op])
            with self.subTest(mod=mod.__name__):
                # Memory SRC2 via scaled disp8, both forms.
                m = run(mod, [0x62, 0xF1, 0x6C, 0x08, 0x58,
                              0x48, 0x01],
                        {2: PS1}, {0: 0x1000}, {0x1010: PS2})
                self.assertEqual(m.xmm[1], EXPECTED['vaddps'])
                src = 7 | 7 << 32 | 9 << 64 | 7 << 96
                m = run(mod, [0x62, 0xF2, 0x7D, 0x08, 0xC4,
                              0x48, 0x01],
                        {}, {0: 0x1000}, {0x1010: src})
                self.assertEqual(m.xmm[1], 1 << 32 | 3 << 96)
                # Extended registers.
                m = run(mod, [0x62, 0x51, 0x2C, 0x08, 0x58, 0xCB],
                        {10: PS1, 11: PS2})
                self.assertEqual(m.xmm[9], EXPECTED['vaddps'])
                # NaN: vmax/vmin return SRC2, vadd quiets
                # the first NaN operand.
                nan = 0x7FC00001
                src1 = nan | pack_ps([0.0, 2.0, 3.0, 4.0])
                for op in ('vmaxps', 'vminps'):
                    m = run(mod, CASES[op], {2: src1, 3: PS2})
                    self.assertEqual(m.xmm[1] & 0xFFFFFFFF,
                                     struct.unpack(
                                         "<I",
                                         struct.pack("<f", 10.0))[0])
                m = run(mod, CASES['vaddps'], {2: src1, 3: PS2})
                self.assertEqual(m.xmm[1] & 0xFFFFFFFF,
                                 nan | (1 << 22))


if __name__ == "__main__":
    unittest.main()
