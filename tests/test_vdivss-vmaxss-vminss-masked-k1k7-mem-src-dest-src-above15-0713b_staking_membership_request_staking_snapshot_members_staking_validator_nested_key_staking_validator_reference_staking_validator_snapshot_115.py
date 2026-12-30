import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
MODULES = [staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115]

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

UP = (0xCAFEBABE << 96) | (0x12345678 << 64) | (0xDEADBEEF << 32)

class MaskedMemSrcDestSrcAbove15DivMaxMinSs(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x6E, 0x01, 0x5E, 0x48, 0x01], "vdivss", 17, ("m", 0, None, 1, 4, False), 4, 1153, 7),
                    ([0x62, 0x21, 0x7E, 0x87, 0x5E, 0x7C, 0x81, 0x02], "vdivss", 31, ("m", 1, 8, 4, 8, False), 4, 1039, 8),
                    ([0x62, 0xE1, 0x66, 0x02, 0x5F, 0x08], "vmaxss", 17, ("m", 0, None, 1, 0, False), 4, 1234, 6),
                    ([0x62, 0xE1, 0x06, 0x83, 0x5F, 0x40, 0x02], "vmaxss", 16, ("m", 0, None, 1, 8, False), 4, 2011, 7),
                    ([0x62, 0xE1, 0x56, 0x05, 0x5D, 0x62, 0x03], "vminss", 20, ("m", 2, None, 1, 12, False), 4, 1381, 7),
                    ([0x62, 0x21, 0x76, 0x81, 0x5D, 0x7C, 0x81, 0x04], "vminss", 31, ("m", 1, 8, 4, 16, False), 4, 1129, 8),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0x6E, 0x01, 0x5E, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE5), (1, 0xE0),
                                 (2, 0xEE), (2, 0x6F), (2, 0x6D), (2, 0x6A),
                                 (3, 0x00), (3, 0x0F), (3, 0x09), (3, 0x11), (3, 0x21), (3, 0x41), (3, 0x61),
                                 (4, 0x00),
                                 (5, 0xC8), (5, 0xF8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vdivss xmm17{k1=1}, xmm18 (1.5), [rax+4]=2.25 -> 0.6666667, upper from src1
                m = machine(mod, zmm={17: 0x11111111, 18: UP | 0x3FC00000}, k={1: 1},
                            mem={4: (4, 0x40100000)})
                m.step(dec(mod, [0x62, 0xE1, 0x6E, 0x01, 0x5E, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], UP | 0x3F2AAAAB)
                self.assertEqual(m.xmm[17], UP | 0x3F2AAAAB)
                # vdivss xmm31{k7=0}{z}, xmm16, [rcx+r8*4+8] -> low zeroed, upper src1
                m = machine(mod, zmm={31: 0x22222222, 16: UP | 0x3F800000}, k={7: 0, 1: 1},
                            regs={1: 0, 8: 0}, mem={8: (4, 0x40000000)})
                m.step(dec(mod, [0x62, 0x21, 0x7E, 0x87, 0x5E, 0x7C, 0x81, 0x02]))
                self.assertEqual(m.zmm[31], UP)
                # vmaxss xmm17{k2=2} merging mask bit0 clear keeps old dest low, upper src1
                m = machine(mod, zmm={17: 0x11111111, 19: UP | 0x40B00000}, k={2: 2, 1: 1},
                            mem={0: (4, 0x3FC00000)})
                m.step(dec(mod, [0x62, 0xE1, 0x66, 0x02, 0x5F, 0x08]))
                self.assertEqual(m.zmm[17], UP | 0x11111111)
                # vmaxss xmm16{k3=1}{z}, xmm31 (5.5), [rax+8]=1.5 -> 5.5 (src1 strictly greater)
                m = machine(mod, zmm={16: 0x33333333, 31: UP | 0x40B00000}, k={3: 1},
                            mem={8: (4, 0x3FC00000)})
                m.step(dec(mod, [0x62, 0xE1, 0x06, 0x83, 0x5F, 0x40, 0x02]))
                self.assertEqual(m.zmm[16], UP | 0x40B00000)
                # vminss xmm20{k5=3}, xmm21 (-2.0), [rdx+12]=3.0 -> -2.0 (src1 strictly less)
                m = machine(mod, zmm={20: 0x44444444, 21: UP | 0xC0000000}, k={5: 3},
                            mem={12: (4, 0x40400000)})
                m.step(dec(mod, [0x62, 0xE1, 0x56, 0x05, 0x5D, 0x62, 0x03]))
                self.assertEqual(m.zmm[20], UP | 0xC0000000)
                # vminss xmm31{k1=0}{z}, xmm17, SIB mem -> low zeroed, upper src1
                m = machine(mod, zmm={31: 0x55555555, 17: UP | 0x40000000}, k={1: 0},
                            regs={1: 0, 8: 0}, mem={16: (4, 0x40400000)})
                m.step(dec(mod, [0x62, 0x21, 0x76, 0x81, 0x5D, 0x7C, 0x81, 0x04]))
                self.assertEqual(m.zmm[31], UP)
                # vmaxss xmm16{k3=1}{z}, xmm31 NaN payload, [rax+8]=1.5 -> memory bits (src1 not > src2)
                m = machine(mod, zmm={16: 0x33333333, 31: UP | 0x7FC00001}, k={3: 1},
                            mem={8: (4, 0x3FC00000)})
                m.step(dec(mod, [0x62, 0xE1, 0x06, 0x83, 0x5F, 0x40, 0x02]))
                self.assertEqual(m.zmm[16], UP | 0x3FC00000)
                # vminss xmm20{k5=1}, xmm21 (+0.0), [rdx+12]=-0.0 -> -0.0 memory bits
                m = machine(mod, zmm={20: 0x44444444, 21: UP}, k={5: 1},
                            mem={12: (4, 0x80000000)})
                m.step(dec(mod, [0x62, 0xE1, 0x56, 0x05, 0x5D, 0x62, 0x03]))
                self.assertEqual(m.zmm[20], UP | 0x80000000)
                # vdivss xmm17{k1=1}, xmm18 (1.5), [rax+4]=+0.0 -> +inf
                m = machine(mod, zmm={17: 0x11111111, 18: UP | 0x3FC00000}, k={1: 1},
                            mem={4: (4, 0x00000000)})
                m.step(dec(mod, [0x62, 0xE1, 0x6E, 0x01, 0x5E, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], UP | 0x7F800000)
if __name__ == "__main__":
    unittest.main()
