import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import funding_premium115  # noqa: E402
import hl_quantities_deploy_dispatch_115  # noqa: E402
import hl_quantities_ring_map_115  # noqa: E402
import node_runtime_clap_arg_display_115  # noqa: E402
import order_band_gates_115  # noqa: E402
MODULES = [funding_premium115, hl_quantities_deploy_dispatch_115, hl_quantities_ring_map_115, node_runtime_clap_arg_display_115, order_band_gates_115]

class FakeMemory:
    def __init__(self): self.mem = {}
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")

def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, zmm=None, mem=None, regs=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8; m.zmm = [0] * 32
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (regs or {}).items(): m.regs[i] = v
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for addr, (count, value) in (mem or {}).items(): m.memory.write(addr, count, value)
    return m

DUPPER = 0xD0000003D0000002D0000001 << 32
SUPPER = 0x500000035000000250000001 << 32
def model(value):
    return SUPPER | struct.unpack("<I", struct.pack("<f", float(value & 0xFFFFFFFF)))[0]

class UnmaskedMemDestAbove15Vcvtusi2ss(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x56, 0x08, 0x7B, 0x48, 0x08], "vcvtusi2ss", 17, ("m", 0, None, 1, 32, False), 16, 5 << 8, 7),
                    ([0x62, 0x21, 0x2E, 0x00, 0x7B, 0x4C, 0x81, 0x10], "vcvtusi2ss", 25, ("m", 1, 8, 4, 64, False), 16, 26 << 8, 8),
                    ([0x62, 0x61, 0x0E, 0x00, 0x7B, 0x38], "vcvtusi2ss", 31, ("m", 0, None, 1, 0, False), 16, 30 << 8, 6),
                    ([0x62, 0xE1, 0x56, 0x08, 0x7B, 0x48, 0x10], "vcvtusi2ss", 17, ("m", 0, None, 1, 64, False), 16, 5 << 8, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0x56, 0x08, 0x7B, 0x48, 0x08]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE3),
                                 (2, 0xD6), (2, 0x52), (2, 0x57), (2, 0x55),
                                 (2, 0x54), (3, 0x0A), (3, 0x88), (3, 0x18),
                                 (3, 0x28), (3, 0x48), (3, 0x68), (4, 0x7A),
                                 (4, 0x78), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0xF3] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for value in [0, 1, 16777215, 16777217, 16777219,
                              0x80000000, 0xFFFFFFFF, 0xFFFFFF00, 0x12345678]:
                    m = machine(mod, zmm={17: DUPPER | 0xDEADBEEF | (0xFF << 200),
                                          5: SUPPER | 0x11111111},
                                mem={32: (4, value)})
                    m.step(dec(mod, [0x62, 0xE1, 0x56, 0x08, 0x7B, 0x48, 0x08]))
                    self.assertEqual(m.zmm[17], model(value))
                    self.assertEqual(m.xmm[17], model(value))
                m = machine(mod, zmm={31: DUPPER | 0xDEADBEEF, 30: SUPPER | 0x11111111},
                            mem={0: (4, 0xFFFFFFFF)})
                m.step(dec(mod, [0x62, 0x61, 0x0E, 0x00, 0x7B, 0x38]))
                self.assertEqual(m.zmm[31], model(0xFFFFFFFF))
if __name__ == "__main__":
    unittest.main()
