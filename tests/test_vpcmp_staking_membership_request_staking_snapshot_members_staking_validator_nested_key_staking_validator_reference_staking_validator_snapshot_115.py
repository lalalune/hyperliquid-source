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


# vpcmpd/vpcmpq/vpcmpud/vpcmpuq k1, xmm2, xmm3, imm8
CASES = {"vpcmpd": [0x62, 0xF3, 0x6D, 0x08, 0x1F, 0xCB],
         "vpcmpq": [0x62, 0xF3, 0xED, 0x08, 0x1F, 0xCB],
         "vpcmpud": [0x62, 0xF3, 0x6D, 0x08, 0x1E, 0xCB],
         "vpcmpuq": [0x62, 0xF3, 0xED, 0x08, 0x1E, 0xCB]}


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
                row = dec(mod, [0x62, 0xF3, 0x6D, 0x08, 0x1F, 0x48, 0x01, 0x04])
                self.assertEqual((row.b[0], row.b[4], row.cc),
                                 ("m", 16, 2 | (4 << 8)))
                row = dec(mod, [0x62, 0xF3, 0xED, 0x08, 0x1F, 0x48, 0xFF, 0x01])
                self.assertEqual((row.b[0], row.b[4], row.cc),
                                 ("m", -16, 2 | (1 << 8)))
                row = dec(mod, [0x62, 0xF3, 0x6D, 0x08, 0x1F, 0xFB, 0x07])
                self.assertEqual(row.a, ("k", 7))
                for raw in ([0x62, 0xF3, 0x6D, 0x09, 0x1F, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x88, 0x1F, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x28, 0x1F, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x18, 0x1F, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6E, 0x08, 0x1F, 0xCB, 0x00],
                            [0x62, 0xF2, 0x6D, 0x08, 0x1F, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x00, 0x1F, 0xCB, 0x00],
                            [0x62, 0x73, 0x6D, 0x08, 0x1F, 0xCB, 0x00],
                            [0x62, 0xE3, 0x6D, 0x08, 0x1F, 0xCB, 0x00],
                            [0x62, 0x93, 0x6D, 0x08, 0x1F, 0xCB, 0x00]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # src1 [-1, 2, 3, INT_MAX], src2 [1, 2, -5, -1]
        src = {2: pack(32, [-1, 2, 3, 0x7FFFFFFF]),
               3: pack(32, [1, 2, -5, -1])}
        want_d = [0x2, 0x1, 0x3, 0x0, 0xD, 0xE, 0xC, 0xF]
        want_ud = [0x2, 0xC, 0xE, 0x0, 0xD, 0x3, 0x1, 0xF]
        # src1 [-1, 5], src2 [1, 5]
        srcq = {2: pack(64, [-1, 5]), 3: pack(64, [1, 5])}
        want_q = [0x2, 0x1, 0x3, 0x0, 0x1, 0x2, 0x0, 0x3]
        want_uq = [0x2, 0x0, 0x2, 0x0, 0x1, 0x3, 0x1, 0x3]
        for mod in MODS:
            for imm in range(8):
                with self.subTest(mod=mod.__name__, op="vpcmpd", imm=imm):
                    m = run(mod, CASES["vpcmpd"] + [imm], dict(src))
                    self.assertEqual(m.k[1], want_d[imm])
                with self.subTest(mod=mod.__name__, op="vpcmpud", imm=imm):
                    m = run(mod, CASES["vpcmpud"] + [imm], dict(src))
                    self.assertEqual(m.k[1], want_ud[imm])
                with self.subTest(mod=mod.__name__, op="vpcmpq", imm=imm):
                    m = run(mod, CASES["vpcmpq"] + [imm], dict(srcq))
                    self.assertEqual(m.k[1], want_q[imm])
                with self.subTest(mod=mod.__name__, op="vpcmpuq", imm=imm):
                    m = run(mod, CASES["vpcmpuq"] + [imm], dict(srcq))
                    self.assertEqual(m.k[1], want_uq[imm])
            with self.subTest(mod=mod.__name__, op="imm-high-bits"):
                m = run(mod, CASES["vpcmpd"] + [0xF8], dict(src))
                self.assertEqual(m.k[1], want_d[0])
            with self.subTest(mod=mod.__name__, op="upper-cleared"):
                m = run(mod, CASES["vpcmpd"] + [3], dict(src),
                        k={1: 0xFF})
                self.assertEqual(m.k[1], 0)
            with self.subTest(mod=mod.__name__, op="k7"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x08, 0x1F, 0xFB, 0x07],
                        dict(src), k={1: 0x5A})
                self.assertEqual((m.k[7], m.k[1]), (0xF, 0x5A))
            with self.subTest(mod=mod.__name__, op="mem-d"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x08, 0x1F, 0x48, 0x01, 0x04],
                        {2: src[2]}, {0: 0x1000}, {0x1010: src[3]})
                self.assertEqual(m.k[1], want_d[4])
            with self.subTest(mod=mod.__name__, op="mem-q"):
                m = run(mod, [0x62, 0xF3, 0xED, 0x08, 0x1F, 0x48, 0xFF, 0x01],
                        {2: srcq[2]}, {0: 0x1000}, {0x0FF0: srcq[3]})
                self.assertEqual(m.k[1], want_q[1])


if __name__ == "__main__":
    unittest.main()
