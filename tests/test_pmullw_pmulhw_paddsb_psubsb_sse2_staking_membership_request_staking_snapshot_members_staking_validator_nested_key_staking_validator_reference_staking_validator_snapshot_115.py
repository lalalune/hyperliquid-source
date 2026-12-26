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


OPC = {"pmullw": 0xD5, "pmulhw": 0xE5, "pmulhuw": 0xE4,
       "paddsb": 0xEC, "paddsw": 0xED, "paddusb": 0xDC,
       "paddusw": 0xDD, "psubsb": 0xE8, "psubsw": 0xE9,
       "psubusb": 0xD8, "psubusw": 0xD9}

def enc(op):
    return [0x66, 0x0F, OPC[op], 0xC1]  # xmm0, xmm1

class Sse2MulSatTests(unittest.TestCase):
    def test_decode(self):
        for op in OPC:
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, enc(op)).op, op)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # pmullw: 3*4=12, (-2)*5=-10
                m = run(mod, enc("pmullw"),
                        {0: 3 | 0xFFFE << 16, 1: 4 | 5 << 16})
                self.assertEqual(m.xmm[0], 12 | 0xFFF6 << 16)
                # pmulhw: 0x4000*0x4000 -> 0x1000; (-1)*(-1)=1 -> 0
                m = run(mod, enc("pmulhw"),
                        {0: 0x4000 | 0xFFFF << 16,
                         1: 0x4000 | 0xFFFF << 16})
                self.assertEqual(m.xmm[0], 0x1000)
                # pmulhuw: 0xFFFF*0xFFFF -> 0xFFFE
                m = run(mod, enc("pmulhuw"), {0: 0xFFFF, 1: 0xFFFF})
                self.assertEqual(m.xmm[0], 0xFFFE)
                # paddsb saturation: 100+100 -> 127, (-100)+(-100) -> -128
                m = run(mod, enc("paddsb"),
                        {0: 100 | 0x9C << 8, 1: 100 | 0x9C << 8})
                self.assertEqual(m.xmm[0], 0x7F | 0x80 << 8)
                # paddsw: 30000+30000 -> 32767
                m = run(mod, enc("paddsw"), {0: 30000, 1: 30000})
                self.assertEqual(m.xmm[0], 32767)
                # paddusb: 200+100 -> 255
                m = run(mod, enc("paddusb"), {0: 200, 1: 100})
                self.assertEqual(m.xmm[0], 255)
                # paddusw: 60000+60000 -> 65535
                m = run(mod, enc("paddusw"), {0: 60000, 1: 60000})
                self.assertEqual(m.xmm[0], 65535)
                # psubsb: (-100)-100 -> -128; 100-(-100) -> 127
                m = run(mod, enc("psubsb"),
                        {0: 0x9C | 100 << 8, 1: 100 | 0x9C << 8})
                self.assertEqual(m.xmm[0], 0x80 | 0x7F << 8)
                # psubsw: -30000-30000 -> -32768
                m = run(mod, enc("psubsw"),
                        {0: (1 << 16) - 30000, 1: 30000})
                self.assertEqual(m.xmm[0], 0x8000)
                # psubusb: 10-20 -> 0; psubusw: 10-20 -> 0
                m = run(mod, enc("psubusb"), {0: 10, 1: 20})
                self.assertEqual(m.xmm[0], 0)
                m = run(mod, enc("psubusw"), {0: 10, 1: 20})
                self.assertEqual(m.xmm[0], 0)

if __name__ == "__main__":
    unittest.main()
