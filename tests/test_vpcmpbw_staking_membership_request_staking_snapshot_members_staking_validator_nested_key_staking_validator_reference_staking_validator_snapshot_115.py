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


# vpcmpb/vpcmpw/vpcmpub/vpcmpuw k1, xmm2, xmm3, imm8
CASES = {"vpcmpb": [0x62, 0xF3, 0x6D, 0x08, 0x3F, 0xCB],
         "vpcmpw": [0x62, 0xF3, 0xED, 0x08, 0x3F, 0xCB],
         "vpcmpub": [0x62, 0xF3, 0x6D, 0x08, 0x3E, 0xCB],
         "vpcmpuw": [0x62, 0xF3, 0xED, 0x08, 0x3E, 0xCB]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw + [0x05])
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw) + 1)
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("k", 1), ("x", 3), 2 | (5 << 8)))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF3, 0x6D, 0x08, 0x3F, 0x48, 0x01, 0x04])
                self.assertEqual((row.b[0], row.b[4], row.cc),
                                 ("m", 16, 2 | (4 << 8)))
                row = dec(mod, [0x62, 0xF3, 0xED, 0x08, 0x3F, 0x48, 0xFF, 0x01])
                self.assertEqual((row.b[0], row.b[4], row.cc),
                                 ("m", -16, 2 | (1 << 8)))
                row = dec(mod, [0x62, 0xF3, 0x6D, 0x08, 0x3F, 0xFB, 0x07])
                self.assertEqual(row.a, ("k", 7))
                for raw in ([0x62, 0xF3, 0x6D, 0x09, 0x3F, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x88, 0x3F, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x28, 0x3F, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x18, 0x3F, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6E, 0x08, 0x3F, 0xCB, 0x00],
                            [0x62, 0xF2, 0x6D, 0x08, 0x3F, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x00, 0x3F, 0xCB, 0x00],
                            [0x62, 0x73, 0x6D, 0x08, 0x3F, 0xCB, 0x00],
                            [0x62, 0xE3, 0x6D, 0x08, 0x3F, 0xCB, 0x00],
                            [0x62, 0x93, 0x6D, 0x08, 0x3F, 0xCB, 0x00]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        src = {2: pack(8, [-1, 2, 3, 127, -128, 0, 10, -5,
                           100, -100, 1, -1, 42, 42, -42, 0]),
               3: pack(8, [1, 2, -5, -1, 127, 0, 10, 5,
                           -100, 100, 1, 1, 41, 43, -42, 1])}
        want_b = [0x4462, 0xAA91, 0xEEF3, 0x0,
                  0xBB9D, 0x556E, 0x110C, 0xFFFF]
        want_ub = [0x4462, 0xA10C, 0xE56E, 0x0,
                   0xBB9D, 0x5EF3, 0x1A91, 0xFFFF]
        srcw = {2: pack(16, [-1, 2, 300, 32767, -32768, 0, 42, -42]),
                3: pack(16, [1, 2, -5, -1, 32767, 0, 41, -42])}
        want_w = [0xA2, 0x11, 0xB3, 0x0, 0x5D, 0xEE, 0x4C, 0xFF]
        want_uw = [0xA2, 0x0C, 0xAE, 0x0, 0x5D, 0xF3, 0x51, 0xFF]
        for mod in MODS:
            for imm in range(8):
                with self.subTest(mod=mod.__name__, op="vpcmpb", imm=imm):
                    m = run(mod, CASES["vpcmpb"] + [imm], dict(src))
                    self.assertEqual(m.k[1], want_b[imm])
                with self.subTest(mod=mod.__name__, op="vpcmpub", imm=imm):
                    m = run(mod, CASES["vpcmpub"] + [imm], dict(src))
                    self.assertEqual(m.k[1], want_ub[imm])
                with self.subTest(mod=mod.__name__, op="vpcmpw", imm=imm):
                    m = run(mod, CASES["vpcmpw"] + [imm], dict(srcw))
                    self.assertEqual(m.k[1], want_w[imm])
                with self.subTest(mod=mod.__name__, op="vpcmpuw", imm=imm):
                    m = run(mod, CASES["vpcmpuw"] + [imm], dict(srcw))
                    self.assertEqual(m.k[1], want_uw[imm])
            with self.subTest(mod=mod.__name__, op="imm-high-bits"):
                m = run(mod, CASES["vpcmpb"] + [0xF8], dict(src))
                self.assertEqual(m.k[1], want_b[0])
                m = run(mod, CASES["vpcmpw"] + [0xFF], dict(srcw))
                self.assertEqual(m.k[1], want_w[7])
            with self.subTest(mod=mod.__name__, op="upper-cleared"):
                m = run(mod, CASES["vpcmpw"] + [3], dict(srcw),
                        k={1: 0xFFFF})
                self.assertEqual(m.k[1], 0)
            with self.subTest(mod=mod.__name__, op="k7"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x08, 0x3F, 0xFB, 0x07],
                        dict(src), k={1: 0x5A5A})
                self.assertEqual((m.k[7], m.k[1]), (0xFFFF, 0x5A5A))
            with self.subTest(mod=mod.__name__, op="mem-b"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x08, 0x3F, 0x48, 0x01, 0x04],
                        {2: src[2]}, {0: 0x1000}, {0x1010: src[3]})
                self.assertEqual(m.k[1], want_b[4])
            with self.subTest(mod=mod.__name__, op="mem-w"):
                m = run(mod, [0x62, 0xF3, 0xED, 0x08, 0x3F, 0x48, 0xFF, 0x01],
                        {2: srcw[2]}, {0: 0x1000}, {0x0FF0: srcw[3]})
                self.assertEqual(m.k[1], want_w[1])

if __name__ == "__main__":
    unittest.main()
