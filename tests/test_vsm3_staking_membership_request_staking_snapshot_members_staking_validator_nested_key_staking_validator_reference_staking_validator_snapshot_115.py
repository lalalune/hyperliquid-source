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


# dest xmm1 (also input), SRC1 xmm2, SRC2 xmm3
CASES = {'vsm3msg1': [0xC4, 0xE2, 0x68, 0xDA, 0xCB],
         'vsm3msg2': [0xC4, 0xE2, 0x69, 0xDA, 0xCB],
         'vsm3rnds2': [0xC4, 0xE3, 0x69, 0xDE, 0xCB, 0x00]}
DST = [0x01234567, 0x89ABCDEF, 0xFEDCBA98, 0x76543210]
SRC1 = [0x0F1E2D3C, 0x4B5A6978, 0x8796A5B4, 0xC3D2E1F0]
SRC2 = [0x13579BDF, 0x2468ACE0, 0x10203040, 0x50607080]


def pack(lanes):
    return sum(v << (32 * i) for i, v in enumerate(lanes))


def unpack(value):
    return [(value >> (32 * i)) & 0xFFFFFFFF for i in range(4)]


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
                    self.assertEqual(row.size, len(raw))
                    if op == "vsm3rnds2":
                        self.assertEqual(row.target, 0)
                    # W=1, L=1, wrong map, wrong pp, wrong opcode
                    for bad in ([0xC4, raw[1], raw[2] | 0x80] + raw[3:],
                                [0xC4, raw[1], raw[2] | 0x04] + raw[3:],
                                [0xC4, raw[1] ^ 0x03, raw[2]] + raw[3:],
                                [0xC4, raw[1], raw[2] ^ 0x03] + raw[3:],
                                [0xC4, raw[1], raw[2], 0xDB] + raw[4:],
                                [0x66] + raw):
                        with self.assertRaises(mod.EvidenceError):
                            dec(mod, bad)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # pp=2 on DA is vsm4key4, not SM3.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [0xC4, 0xE2, 0x6A, 0xDA, 0xCB])
                # Extended dest/source: vsm3msg1 xmm9, xmm2, xmm10.
                row = dec(mod, [0xC4, 0x42, 0x68, 0xDA, 0xCA])
                self.assertEqual(row.a, ("x", 9))
                self.assertEqual(row.b, ("x", 10))
                self.assertEqual(row.cc, 2)
                # Memory SRC2 and rnds2 imm8 bounds.
                row = dec(mod, [0xC4, 0xE3, 0x69, 0xDE, 0x08, 62])
                self.assertEqual(row.b[0], "m")
                self.assertEqual(row.target, 62)
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [0xC4, 0xE3, 0x69, 0xDE, 0xCB, 63])

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                xmm = {1: pack(DST), 2: pack(SRC1), 3: pack(SRC2)}
                m = run(mod, CASES["vsm3msg1"], xmm)
                self.assertEqual(unpack(m.xmm[1]),
                                 [0xF3F32E2E, 0x6A62B7BF,
                                  0x51710464, 0x4F6F4BAB])
                # msg2 on the msg1 intermediate.
                m = run(mod, CASES["vsm3msg2"],
                        {1: m.xmm[1],
                         2: pack([0x11112222, 0x33334444,
                                  0x55556666, 0x77778888]),
                         3: pack([0x9999AAAA, 0xBBBBCCCC,
                                  0xDDDDEEEE, 0xFFFF0000])})
                self.assertEqual(unpack(m.xmm[1]),
                                 [0xE2FB958C, 0x487B596A,
                                  0x261FD9A0, 0x47C9F8B6])
                for imm, want in (
                        (0, [0x41C3C80C, 0x5768347B,
                             0x192D7D3C, 0xE7535965]),
                        (15, [0x9FF4B8C3, 0xF7241A2F,
                              0x16447100, 0xC3B25659]),
                        (16, [0xF30D5089, 0xC2D14EDC,
                              0x726C5A57, 0xFD47D4AF]),
                        (62, [0xBD65BFD3, 0x0F22BB5F,
                              0x3A27E708, 0xDAB655A2])):
                    raw = CASES["vsm3rnds2"][:5] + [imm]
                    m = run(mod, raw, xmm)
                    self.assertEqual(unpack(m.xmm[1]), want)
                # Memory SRC2.
                m = run(mod, [0xC4, 0xE2, 0x68, 0xDA, 0x08],
                        {1: pack(DST), 2: pack(SRC1)},
                        {0: 0x1000}, {0x1000: pack(SRC2)})
                self.assertEqual(unpack(m.xmm[1]),
                                 [0xF3F32E2E, 0x6A62B7BF,
                                  0x51710464, 0x4F6F4BAB])

if __name__ == "__main__":
    unittest.main()
