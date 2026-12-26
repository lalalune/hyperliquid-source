import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import funding_premium115  # noqa: E402
import hl_quantities_deploy_dispatch_115  # noqa: E402
import hl_quantities_ring_map_115  # noqa: E402
import node_runtime_clap_arg_display_115  # noqa: E402
import order_band_gates_115  # noqa: E402

MODS = (funding_premium115, hl_quantities_deploy_dispatch_115, hl_quantities_ring_map_115, node_runtime_clap_arg_display_115, order_band_gates_115,)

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


def run2(mod, raw, regs=None, mem=None, cf=False):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = cf
    machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, data in (mem or {}).items():
        for i, b in enumerate(data):
            machine.memory.mem[addr + i] = b
    machine.step(dec(mod, raw))
    return machine

class OneByteTests(unittest.TestCase):
    def test_decode(self):
        cases = {"xlat": [0xD7], "clc": [0xF8], "stc": [0xF9],
                 "cmc": [0xF5], "xchg8": [0x86, 0xC1],
                 "xchgrax": [0x91],
                 "movmoffs": [0xA1] + [0] * 8}
        for op, raw in cases.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertIn(dec(mod, raw).op, (op, {'xchg8':'xchg','xchgrax':'xchg','movmoffs':'mov'}.get(op, op)))

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run2(mod, [0xD7], regs={0: 5, 3: 0x1000},
                         mem={0x1005: bytes([0xAB])})
                self.assertEqual(m.regs[0] & 0xFF, 0xAB)
                self.assertFalse(run2(mod, [0xF8], cf=True).cf)
                self.assertTrue(run2(mod, [0xF9]).cf)
                self.assertTrue(run2(mod, [0xF5]).cf)
                self.assertFalse(run2(mod, [0xF5], cf=True).cf)
                # xchg cl, al (86 C1)
                m = run2(mod, [0x86, 0xC1],
                         regs={0: 0x1111111111111111,
                               1: 0x2222222222222222})
                self.assertEqual(m.regs[0] & 0xFF, 0x22)
                self.assertEqual(m.regs[1] & 0xFF, 0x11)
                # xchg eax, ecx (91) zero-extends both
                m = run2(mod, [0x91],
                         regs={0: 0xFFFFFFFF00000001,
                               1: 0xEEEEEEEE00000002})
                self.assertEqual(m.regs[0], 2)
                self.assertEqual(m.regs[1], 1)
                # mov eax, moffs64 / mov moffs64, eax / mov al, moffs
                addr = (0x2000).to_bytes(8, "little")
                m = run2(mod, [0xA1] + list(addr),
                         mem={0x2000: (0xCAFEBABE).to_bytes(4, "little")})
                self.assertEqual(m.regs[0], 0xCAFEBABE)
                m = run2(mod, [0xA3] + list(addr),
                         regs={0: 0x12345678})
                self.assertEqual(m.memory.read(0x2000, 4), 0x12345678)
                m = run2(mod, [0xA0] + list(addr),
                         regs={0: 0xFF00}, mem={0x2000: b"Q"})
                self.assertEqual(m.regs[0], 0xFF51)

if __name__ == "__main__":
    unittest.main()
