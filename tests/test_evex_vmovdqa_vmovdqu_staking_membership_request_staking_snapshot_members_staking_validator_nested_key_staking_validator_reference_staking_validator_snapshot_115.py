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
EXPECTED = {'staking_membership_request115': ['vmovdqa32', 'vmovdqa64', 'vmovdqu8', 'vmovdqu16', 'vmovdqu32', 'vmovdqu64'], 'staking_snapshot_members115': ['vmovdqa32', 'vmovdqa64', 'vmovdqu8', 'vmovdqu16', 'vmovdqu32', 'vmovdqu64'], 'staking_validator_nested_key115': ['vmovdqa32', 'vmovdqa64', 'vmovdqu8', 'vmovdqu16', 'vmovdqu32', 'vmovdqu64'], 'staking_validator_reference115': ['vmovdqa32', 'vmovdqa64', 'vmovdqu8', 'vmovdqu16', 'vmovdqu32', 'vmovdqu64'], 'staking_validator_snapshot115': ['vmovdqa32', 'vmovdqa64', 'vmovdqu8', 'vmovdqu16', 'vmovdqu32', 'vmovdqu64']}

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


P1 = {"vmovdqa32": 0x7D, "vmovdqa64": 0xFD, "vmovdqu8": 0x7F,
      "vmovdqu16": 0xFF, "vmovdqu32": 0x7E, "vmovdqu64": 0xFE}
VALUE = 0x0123456789ABCDEFFEDCBA9876543210


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op in EXPECTED[mod.__name__]:
                p1 = P1[op]
                with self.subTest(mod=mod.__name__, op=op):
                    load = dec(mod, [0x62, 0xF1, p1, 0x08, 0x6F, 0xCA])
                    self.assertEqual((load.op, load.a, load.b, load.cc,
                                      load.size),
                                     (op, ("x", 1), ("x", 2), 0, 6))
                    store = dec(mod, [0x62, 0xF1, p1, 0x08, 0x7F, 0xCA])
                    self.assertEqual((store.op, store.a, store.b,
                                      store.cc, store.size),
                                     (op, ("x", 1), ("x", 2), 1, 6))
                    mem = dec(mod, [0x62, 0xF1, p1, 0x08, 0x6F, 0x08])
                    self.assertEqual(mem.b[0], "m")
                    # EVEX compressed disp8 is scaled by 16.
                    disp = dec(mod, [0x62, 0xF1, p1, 0x08, 0x7F,
                                     0x48, 0x01])
                    self.assertEqual((disp.size, disp.b[4]), (7, 16))
                    # Extended registers stay in xmm0-15.
                    ext = dec(mod, [0x62, 0x51, p1, 0x08, 0x6F, 0xCA])
                    self.assertEqual((ext.a, ext.b),
                                     (("x", 9), ("x", 10)))
                    for bad in ([0x62, 0xF1, p1, 0x28, 0x6F, 0xCA],
                                [0x62, 0xF1, p1, 0x09, 0x6F, 0xCA],
                                [0x62, 0xF1, p1, 0x88, 0x6F, 0xCA],
                                [0x62, 0xF1, p1, 0x18, 0x6F, 0xCA],
                                [0x62, 0xF1, p1, 0x00, 0x6F, 0xCA],
                                [0x62, 0xF2, p1, 0x08, 0x6F, 0xCA],
                                [0x62, 0xE1, p1, 0x08, 0x6F, 0xCA],
                                [0x62, 0xB1, p1, 0x08, 0x6F, 0xCA],
                                [0x62, 0xF1, p1 & 0xC7, 0x08, 0x6F, 0xCA],
                                [0x62, 0xF1, p1, 0x08, 0x6E, 0xCA]):
                        with self.assertRaises(mod.EvidenceError):
                            dec(mod, bad)

    def test_execute(self):
        for mod in MODS:
            for op in EXPECTED[mod.__name__]:
                p1 = P1[op]
                with self.subTest(mod=mod.__name__, op=op):
                    m = run(mod, [0x62, 0xF1, p1, 0x08, 0x6F, 0xCA],
                            {1: 0xAA, 2: VALUE})
                    self.assertEqual(m.xmm[1], VALUE)
                    self.assertEqual(m.xmm[2], VALUE)
                    m = run(mod, [0x62, 0xF1, p1, 0x08, 0x6F, 0x08],
                            {1: 0xAA}, {0: 0x1000}, {0x1000: VALUE})
                    self.assertEqual(m.xmm[1], VALUE)
                    m = run(mod, [0x62, 0xF1, p1, 0x08, 0x7F, 0xCA],
                            {1: VALUE, 2: 0xBB})
                    self.assertEqual(m.xmm[2], VALUE)
                    self.assertEqual(m.xmm[1], VALUE)
                    m = run(mod, [0x62, 0xF1, p1, 0x08, 0x7F, 0x48, 0x01],
                            {1: VALUE}, {0: 0x1000})
                    self.assertEqual(m.memory.read(0x1010, 16), VALUE)
                    self.assertEqual(m.memory.read(0x1000, 16), 0)


if __name__ == "__main__":
    unittest.main()
