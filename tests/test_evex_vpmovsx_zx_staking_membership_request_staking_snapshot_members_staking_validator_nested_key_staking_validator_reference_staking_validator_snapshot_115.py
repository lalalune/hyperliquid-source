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


OPS = ["vpmovsxbw", "vpmovsxbd", "vpmovsxbq", "vpmovsxwd",
       "vpmovsxwq", "vpmovsxdq", "vpmovzxbw", "vpmovzxbd",
       "vpmovzxbq", "vpmovzxwd", "vpmovzxwq", "vpmovzxdq"]
CASES = {op: [0x62, 0xF2, 0x7D, 0x08,
              (0x20 if op[5] == "s" else 0x30)
              + ["bw", "bd", "bq", "wd", "wq", "dq"].index(op[-2:]),
              0xCA] for op in OPS}
SPEC = {"bw": (8, 16), "bd": (8, 32), "bq": (8, 64),
        "wd": (16, 32), "wq": (16, 64), "dq": (32, 64)}


def expected(op, src):
    sb, db = SPEC[op[-2:]]
    out = 0
    for lane in range(128 // db):
        v = (src >> (sb * lane)) & ((1 << sb) - 1)
        if op[5] == "s" and v >> (sb - 1):
            v |= ((1 << db) - 1) ^ ((1 << sb) - 1)
        out |= v << (db * lane)
    return out


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b),
                                     (("x", 1), ("x", 2)))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0x7D, 0x08, 0x20, 0x48, 0x01])
                self.assertEqual((row.b[0], row.b[4]), ("m", 8))
                row = dec(mod, [0x62, 0x52, 0x7D, 0x08, 0x25, 0xCA])
                self.assertEqual((row.a, row.b), (("x", 9), ("x", 10)))
                for raw in ([0x62, 0xF2, 0x7D, 0x09, 0x20, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x28, 0x20, 0xCA],
                            [0x62, 0xF2, 0x7C, 0x08, 0x20, 0xCA],
                            [0x62, 0xF2, 0x6D, 0x08, 0x20, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x08, 0x20, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x08, 0x26, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        src = int.from_bytes(bytes(
            [0x80, 0x7F, 0xFF, 0x01, 0x00, 0x80, 0x12, 0x34,
             9, 9, 9, 9, 9, 9, 9, 9]), "little")
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    m = run(mod, raw, {2: src})
                    self.assertEqual(m.xmm[1], expected(op, src))
            with self.subTest(mod=mod.__name__, op="native-sxbw"):
                m = run(mod, CASES["vpmovsxbw"], {2: src})
                self.assertEqual(
                    m.xmm[1] & 0xFFFFFFFFFFFFFFFF,
                    0x0001FFFF007FFF80)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0x62, 0xF2, 0x7D, 0x08, 0x20, 0x48, 0x01],
                        {}, {0: 0x1000}, {0x1008: src})
                self.assertEqual(m.xmm[1], expected("vpmovsxbw", src))


if __name__ == "__main__":
    unittest.main()
