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
SKIP = {}
ENC = {
    "pextrb": [0x66, 0x0F, 0x3A, 0x14, 0xC8, 0x05],
    "pextrd": [0x66, 0x0F, 0x3A, 0x16, 0xC8, 0x02],
    "pextrq": [0x66, 0x48, 0x0F, 0x3A, 0x16, 0xC8, 0x01],
    "extractps": [0x66, 0x0F, 0x3A, 0x17, 0xC8, 0x03],
    "pinsrb": [0x66, 0x0F, 0x3A, 0x20, 0xC0, 0x07],
    "insertps": [0x66, 0x0F, 0x3A, 0x21, 0xC1, 0x94],
    "pinsrd": [0x66, 0x0F, 0x3A, 0x22, 0xC0, 0x02],
    "pinsrq": [0x66, 0x48, 0x0F, 0x3A, 0x22, 0xC0, 0x01],
}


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


def run(mod, raw, xmm, regs=None):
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
    machine.step(dec(mod, raw))
    return machine


def pack(vals, size):
    return sum((v & ((1 << (8 * size)) - 1)) << (8 * size * i)
               for i, v in enumerate(vals))


class ExtractInsertTests(unittest.TestCase):
    def active(self, op):
        return [m for m in MODS if op not in SKIP.get(m.__name__, [])]

    def test_decode(self):
        for op, raw in ENC.items():
            for mod in self.active(op):
                with self.subTest(mod=mod.__name__, op=op):
                    ins = dec(mod, raw)
                    self.assertEqual(ins.op, op)
                    self.assertEqual(ins.target, raw[-1])

    def test_extract(self):
        src = pack(list(range(16)), 1)
        for mod in self.active("pextrb"):
            with self.subTest(mod=mod.__name__):
                m = run(mod, ENC["pextrb"], {1: src}, {0: 0xFFFFFFFFFFFFFFFF})
                self.assertEqual(m.regs[0], 5)
                raw = [0x66, 0x0F, 0x3A, 0x14, 0x08, 0x0F]
                m = run(mod, raw, {1: src}, {0: 0x1000})
                self.assertEqual(m.memory.read(0x1000, 1), 15)
        srcd = pack([10, 20, 30, 40], 4)
        for mod in self.active("pextrd"):
            with self.subTest(mod=mod.__name__):
                m = run(mod, ENC["pextrd"], {1: srcd}, {0: 0xFFFFFFFFFFFFFFFF})
                self.assertEqual(m.regs[0], 30)
        srcq = pack([0x1122334455667788, 0x99AABBCCDDEEFF00], 8)
        for mod in self.active("pextrq"):
            with self.subTest(mod=mod.__name__):
                m = run(mod, ENC["pextrq"], {1: srcq})
                self.assertEqual(m.regs[0], 0x99AABBCCDDEEFF00)
        for mod in self.active("extractps"):
            with self.subTest(mod=mod.__name__):
                m = run(mod, ENC["extractps"], {1: srcd}, {0: 0xFFFFFFFFFFFFFFFF})
                self.assertEqual(m.regs[0], 40)

    def test_insert(self):
        dest = pack(list(range(16)), 1)
        for mod in self.active("pinsrb"):
            with self.subTest(mod=mod.__name__):
                m = run(mod, ENC["pinsrb"], {0: dest}, {0: 0x1AB})
                self.assertEqual(m.xmm[0], pack(list(range(7)) + [0xAB] + list(range(8, 16)), 1))
                raw = [0x66, 0x0F, 0x3A, 0x20, 0x00, 0x00]
                m = run(mod, raw, {0: dest}, {0: 0x1000})
                m2 = run(mod, raw, {0: dest}, {0: 0x1000})
                self.assertEqual(m2.xmm[0] & 0xFF, 0)
        destd = pack([1, 2, 3, 4], 4)
        for mod in self.active("pinsrd"):
            with self.subTest(mod=mod.__name__):
                m = run(mod, ENC["pinsrd"], {0: destd}, {0: 99})
                self.assertEqual(m.xmm[0], pack([1, 2, 99, 4], 4))
        destq = pack([1, 2], 8)
        for mod in self.active("pinsrq"):
            with self.subTest(mod=mod.__name__):
                m = run(mod, ENC["pinsrq"], {0: destq}, {0: 0xDEADBEEF})
                self.assertEqual(m.xmm[0], pack([1, 0xDEADBEEF], 8))
        for mod in self.active("insertps"):
            with self.subTest(mod=mod.__name__):
                m = run(mod, ENC["insertps"], {0: destd, 1: pack([10, 20, 30, 40], 4)})
                self.assertEqual(m.xmm[0], pack([1, 30, 0, 4], 4))

if __name__ == "__main__":
    unittest.main()
