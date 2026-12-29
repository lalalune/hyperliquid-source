import struct, sys, unittest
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

def packw(vals): return sum((v & 0xFFFF) << (16 * i) for i, v in enumerate(vals))

class MaskedMemDestAbove15VpsllwVpsrlwVpsraw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xF1, 0x75, 0x42, 0x71, 0x70, 0x01, 0x05], "vpsllw", 17, ("m", 0, None, 1, 64, False), 64, 1314, 8),
                    ([0x62, 0xB1, 0x35, 0xA3, 0x71, 0x54, 0x81, 0x01, 0x0F], "vpsrlw", 25, ("m", 1, 8, 4, 32, False), 32, 3931, 9),
                    ([0x62, 0xF1, 0x75, 0x02, 0x71, 0x60, 0x01, 0x03], "vpsraw", 17, ("m", 0, None, 1, 16, False), 16, 898, 8),
                    ([0x62, 0xF1, 0x05, 0x87, 0x71, 0x20, 0x00], "vpsraw", 31, ("m", 0, None, 1, 0, False), 16, 143, 7),
                    ([0x62, 0xF1, 0x75, 0x42, 0x71, 0x70, 0x01, 0x14], "vpsllw", 17, ("m", 0, None, 1, 64, False), 64, 5154, 8),
                    ([0x62, 0xF1, 0x75, 0x42, 0x71, 0x60, 0x01, 0x14], "vpsraw", 17, ("m", 0, None, 1, 64, False), 64, 5282, 8),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xF1, 0x75, 0x42, 0x71, 0x70, 0x01, 0x05]
                bad = []
                for idx, val in [(1, 0xE1), (1, 0x71), (1, 0xF2), (1, 0xF3),
                                 (1, 0xF5), (2, 0xF5), (2, 0x71), (2, 0x74),
                                 (2, 0x76), (3, 0x52), (3, 0x4A), (3, 0x40),
                                 (3, 0x62), (4, 0x72), (5, 0x78), (5, 0x40),
                                 (5, 0xF0)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                dest = [0xA000 + i for i in range(32)]
                memw = [(0x8000 + i * 0x1111) & 0xFFFF for i in range(32)]
                # vpsllw zmm17{k2=0xA5A5A5A5} merging imm5 from [rax+64]
                k = 0xA5A5A5A5
                m = machine(mod, zmm={17: packw(dest)}, k={2: k}, mem={64: (64, packw(memw))})
                m.step(dec(mod, [0x62, 0xF1, 0x75, 0x42, 0x71, 0x70, 0x01, 0x05]))
                want = [((memw[i] << 5) & 0xFFFF) if (k >> i) & 1 else dest[i] for i in range(32)]
                self.assertEqual(m.zmm[17], packw(want))
                self.assertEqual(m.xmm[17], packw(want) & ((1 << 128) - 1))
                # vpsrlw ymm25{k3=0xA5A5}{z} zeroing imm15 from SIB memory
                m = machine(mod, zmm={25: packw(dest)}, k={3: 0xA5A5}, regs={1: 0, 8: 0},
                            mem={32: (32, packw(memw[:16]))})
                m.step(dec(mod, [0x62, 0xB1, 0x35, 0xA3, 0x71, 0x54, 0x81, 0x01, 0x0F]))
                want = [(memw[i] >> 15) if (0xA5A5 >> i) & 1 else 0 for i in range(16)]
                self.assertEqual(m.zmm[25], packw(want))
                # vpsraw xmm17{k2=0x81} merging imm3, upper zeroed
                m = machine(mod, zmm={17: packw(dest)}, k={2: 0x81}, mem={16: (16, packw(memw[:8]))})
                m.step(dec(mod, [0x62, 0xF1, 0x75, 0x02, 0x71, 0x60, 0x01, 0x03]))
                def sra(w, n):
                    s = w - 0x10000 if w >> 15 else w
                    return (s >> min(n, 15)) & 0xFFFF
                want = [sra(memw[i], 3) if i in (0, 7) else dest[i] for i in range(8)]
                self.assertEqual(m.zmm[17], packw(want))
                # vpsraw xmm31{k7=0x5A}{z} zeroing imm0 identity on selected lanes
                m = machine(mod, zmm={31: packw(dest)}, k={7: 0x5A}, mem={0: (16, packw(memw[:8]))})
                m.step(dec(mod, [0x62, 0xF1, 0x05, 0x87, 0x71, 0x20, 0x00]))
                want = [memw[i] if (0x5A >> i) & 1 else 0 for i in range(8)]
                self.assertEqual(m.zmm[31], packw(want))
                # vpsllw zmm17{k2} merging imm20: selected lanes zero
                m = machine(mod, zmm={17: packw(dest)}, k={2: k}, mem={64: (64, packw(memw))})
                m.step(dec(mod, [0x62, 0xF1, 0x75, 0x42, 0x71, 0x70, 0x01, 0x14]))
                want = [0 if (k >> i) & 1 else dest[i] for i in range(32)]
                self.assertEqual(m.zmm[17], packw(want))
                # vpsraw zmm17{k2} merging imm20: selected lanes sign fill
                m = machine(mod, zmm={17: packw(dest)}, k={2: k}, mem={64: (64, packw(memw))})
                m.step(dec(mod, [0x62, 0xF1, 0x75, 0x42, 0x71, 0x60, 0x01, 0x14]))
                want = [(0xFFFF if memw[i] >> 15 else 0) if (k >> i) & 1 else dest[i] for i in range(32)]
                self.assertEqual(m.zmm[17], packw(want))
if __name__ == "__main__":
    unittest.main()
