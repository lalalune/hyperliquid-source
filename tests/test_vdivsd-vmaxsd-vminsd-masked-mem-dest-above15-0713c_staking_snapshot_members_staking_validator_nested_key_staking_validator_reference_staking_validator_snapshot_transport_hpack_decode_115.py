import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
MODULES = [staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115]

class FakeMemory:
    def __init__(self): self.mem = {}
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")

def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, zmm=None, k=None, mem=None, regs=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8; m.zmm = [0] * 32
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (regs or {}).items(): m.regs[i] = v
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    for addr, (count, value) in (mem or {}).items(): m.memory.write(addr, count, value)
    return m

class MaskedMemDestAbove15DivsdMaxsdMinsd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0xEF, 0x02, 0x5E, 0x48, 0x08], "vdivsd", 17, ("m", 0, None, 1, 64, False), 8, 1154, 7),
                    ([0x62, 0xE1, 0xEF, 0x82, 0x5F, 0x48, 0x08], "vmaxsd", 17, ("m", 0, None, 1, 64, False), 8, 1178, 7),
                    ([0x62, 0x21, 0x8F, 0x07, 0x5D, 0x7C, 0x81, 0x08], "vminsd", 31, ("m", 1, 8, 4, 64, False), 8, 1959, 8),
                    ([0x62, 0xE1, 0xFF, 0x89, 0x5E, 0x00], "vdivsd", 16, ("m", 0, None, 1, 0, False), 8, 9, 6),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0xEF, 0x02, 0x5E, 0x48, 0x08]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0),
                                 (2, 0x6F), (2, 0xEE), (2, 0xEB), (2, 0xEC),
                                 (3, 0x22), (3, 0x12), (3, 0x00), (3, 0x42),
                                 (4, 0x58), (4, 0x10), (4, 0x5C),
                                 (5, 0xC8), (5, 0xF8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vdivsd xmm17{k2=1}, xmm18, [rax+64]: 4.0/2.0=2.0, upper64 from src1
                m = machine(mod, zmm={17: (0xAA << 100) | 0x3FF0000000000000,
                                      18: (0x1122334455667788 << 64) | 0x4010000000000000},
                            k={2: 1}, mem={64: (8, 0x4000000000000000)})
                m.step(dec(mod, [0x62, 0xE1, 0xEF, 0x02, 0x5E, 0x48, 0x08]))
                self.assertEqual(m.zmm[17], (0x1122334455667788 << 64) | 0x4000000000000000)
                self.assertEqual(m.xmm[17], m.zmm[17])
                # vmaxsd xmm17{k2=0}{z}, xmm18, [rax+64]: zeroing low, upper from src1
                m = machine(mod, zmm={17: 0x3FF0000000000000,
                                      18: (0x1122334455667788 << 64) | 0x4010000000000000},
                            k={2: 0}, mem={64: (8, 0x4000000000000000)})
                m.step(dec(mod, [0x62, 0xE1, 0xEF, 0x82, 0x5F, 0x48, 0x08]))
                self.assertEqual(m.zmm[17], 0x1122334455667788 << 64)
                # vmaxsd mask set, src2 sNaN: result is src2 bits unquieted
                m = machine(mod, zmm={17: 0, 18: (0x1122334455667788 << 64) | 0x3FF0000000000000},
                            k={2: 1}, mem={64: (8, 0x7FF4000000000001)})
                m.step(dec(mod, [0x62, 0xE1, 0xEF, 0x82, 0x5F, 0x48, 0x08]))
                self.assertEqual(m.zmm[17], (0x1122334455667788 << 64) | 0x7FF4000000000001)
                # vmaxsd +0 vs -0 gives -0 (src2); vdivsd 1/+0 gives +inf, 0/0 indefinite QNaN
                m = machine(mod, zmm={17: 0, 18: 0x0000000000000000},
                            k={2: 1}, mem={64: (8, 0x8000000000000000)})
                m.step(dec(mod, [0x62, 0xE1, 0xEF, 0x82, 0x5F, 0x48, 0x08]))
                self.assertEqual(m.zmm[17], 0x8000000000000000)
                m = machine(mod, zmm={17: 0, 18: 0x3FF0000000000000},
                            k={2: 1}, mem={64: (8, 0x0000000000000000)})
                m.step(dec(mod, [0x62, 0xE1, 0xEF, 0x02, 0x5E, 0x48, 0x08]))
                self.assertEqual(m.zmm[17], 0x7FF0000000000000)
                m = machine(mod, zmm={17: 0, 18: 0x0000000000000000},
                            k={2: 1}, mem={64: (8, 0x0000000000000000)})
                m.step(dec(mod, [0x62, 0xE1, 0xEF, 0x02, 0x5E, 0x48, 0x08]))
                self.assertEqual(m.zmm[17], 0xFFF8000000000000)
                # vminsd xmm31{k7=2}, xmm30, [rcx+r8*4+64]: merging mask bit0 clear
                m = machine(mod, zmm={31: (0xBB << 100) | 0x3FF0000000000000,
                                      30: (0x99AABBCCDDEEFF00 << 64) | 0x4008000000000000},
                            k={7: 2}, regs={1: 0, 8: 0}, mem={64: (8, 0x4000000000000000)})
                m.step(dec(mod, [0x62, 0x21, 0x8F, 0x07, 0x5D, 0x7C, 0x81, 0x08]))
                self.assertEqual(m.zmm[31], (0x99AABBCCDDEEFF00 << 64) | 0x3FF0000000000000)
                # vminsd via SIB mask set: min(3.0, 2.0) = 2.0
                m = machine(mod, zmm={31: 0, 30: (0x99AABBCCDDEEFF00 << 64) | 0x4008000000000000},
                            k={7: 1}, regs={1: 0, 8: 0}, mem={64: (8, 0x4000000000000000)})
                m.step(dec(mod, [0x62, 0x21, 0x8F, 0x07, 0x5D, 0x7C, 0x81, 0x08]))
                self.assertEqual(m.zmm[31], (0x99AABBCCDDEEFF00 << 64) | 0x4000000000000000)
                # vdivsd xmm16{k1=1}{z}, xmm0, [rax]: -0.0 / 1.0 = -0.0, upper from src1
                m = machine(mod, zmm={16: 0xFFFFFFFFFFFFFFFF, 0: (0x0102030405060708 << 64) | 0x8000000000000000},
                            k={1: 1}, mem={0: (8, 0x3FF0000000000000)})
                m.step(dec(mod, [0x62, 0xE1, 0xFF, 0x89, 0x5E, 0x00]))
                self.assertEqual(m.zmm[16], (0x0102030405060708 << 64) | 0x8000000000000000)
if __name__ == "__main__":
    unittest.main()
