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

def pack(vals, bits): return sum((v & ((1 << bits) - 1)) << (bits * i) for i, v in enumerate(vals))
def model(old, mem, k, z):
    return [mem[i] if (k >> i) & 1 else (0 if z else old[i]) for i in range(len(old))]

class MaskedMemLoadDestAbove15MovdqaDqu8(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x7D, 0x4A, 0x6F, 0x48, 0x01], "vmovdqa32", 17, ("m", 0, None, 1, 64, False), 64, 34, 7),
                    ([0x62, 0xE1, 0xFD, 0x4A, 0x6F, 0x48, 0x01], "vmovdqa64", 17, ("m", 0, None, 1, 64, False), 64, 98, 7),
                    ([0x62, 0xE1, 0x7F, 0x4A, 0x6F, 0x48, 0x01], "vmovdqu8", 17, ("m", 0, None, 1, 64, False), 64, 162, 7),
                    ([0x62, 0x21, 0x7D, 0xAB, 0x6F, 0x4C, 0x81, 0x01], "vmovdqa32", 25, ("m", 1, 8, 4, 32, False), 32, 27, 8),
                    ([0x62, 0x61, 0x7F, 0x8F, 0x6F, 0x38], "vmovdqu8", 31, ("m", 0, None, 1, 0, False), 16, 143, 6),
                    ([0x62, 0x61, 0xFD, 0x8F, 0x6F, 0x38], "vmovdqa64", 31, ("m", 0, None, 1, 0, False), 16, 79, 6),
                    ([0x62, 0xE1, 0x7D, 0x0A, 0x6F, 0x48, 0x01], "vmovdqa32", 17, ("m", 0, None, 1, 16, False), 16, 2, 7),
                    ([0x62, 0x21, 0x7F, 0xAB, 0x6F, 0x4C, 0x81, 0x01], "vmovdqu8", 25, ("m", 1, 8, 4, 32, False), 32, 155, 8),
                    ([0x62, 0x61, 0xFD, 0xCF, 0x6F, 0x38], "vmovdqa64", 31, ("m", 0, None, 1, 0, False), 64, 111, 6),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0x7D, 0x4A, 0x6F, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE3), (1, 0xE9),
                                 (2, 0x7C), (2, 0x7E), (2, 0xFF), (2, 0x75), (2, 0x79), (2, 0x3D),
                                 (3, 0x48), (3, 0x5A), (3, 0x6A), (3, 0x42),
                                 (4, 0x7F), (4, 0x6E), (4, 0x7E), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                old = [500 + i for i in range(16)]; memv = [600 + i for i in range(16)]
                m = machine(mod, zmm={17: pack(old, 32)}, k={2: 0xA5A5}, mem={64: (64, pack(memv, 32))})
                m.step(dec(mod, [0x62, 0xE1, 0x7D, 0x4A, 0x6F, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], pack(model(old, memv, 0xA5A5, 0), 32))
                old = [700 + i for i in range(8)]; memv = [800 + i for i in range(8)]
                m = machine(mod, zmm={17: pack(old, 64)}, k={2: 0xA5}, mem={64: (64, pack(memv, 64))})
                m.step(dec(mod, [0x62, 0xE1, 0xFD, 0x4A, 0x6F, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], pack(model(old, memv, 0xA5, 0), 64))
                old = list(range(64)); memv = [100 + i for i in range(64)]; km = 0xA5A5A5A5A5A5A5A5
                m = machine(mod, zmm={17: pack(old, 8)}, k={2: km}, mem={64: (64, pack(memv, 8))})
                m.step(dec(mod, [0x62, 0xE1, 0x7F, 0x4A, 0x6F, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], pack(model(old, memv, km, 0), 8))
                old = [500 + i for i in range(8)]; memv = [600 + i for i in range(8)]
                m = machine(mod, zmm={25: pack(old, 32)}, k={3: 5}, regs={1: 0, 8: 0}, mem={32: (32, pack(memv, 32))})
                m.step(dec(mod, [0x62, 0x21, 0x7D, 0xAB, 0x6F, 0x4C, 0x81, 0x01]))
                self.assertEqual(m.zmm[25], pack(model(old, memv, 5, 1), 32))
                old = list(range(64)); memv = [100 + i for i in range(16)]
                m = machine(mod, zmm={31: pack(old, 8)}, k={7: 0xA5}, mem={0: (16, pack(memv, 8))})
                m.step(dec(mod, [0x62, 0x61, 0x7F, 0x8F, 0x6F, 0x38]))
                self.assertEqual(m.zmm[31], pack(model(old[:16], memv, 0xA5, 1), 8))
                self.assertEqual(m.xmm[31], pack(model(old[:16], memv, 0xA5, 1), 8))
                old = [700, 701]; memv = [800, 801]
                m = machine(mod, zmm={31: pack(old, 64) | (0xFF << 200)}, k={7: 1}, mem={0: (16, pack(memv, 64))})
                m.step(dec(mod, [0x62, 0x61, 0xFD, 0x8F, 0x6F, 0x38]))
                self.assertEqual(m.zmm[31], pack(model(old, memv, 1, 1), 64))
                old = [500 + i for i in range(4)]; memv = [600 + i for i in range(4)]
                m = machine(mod, zmm={17: pack(old, 32) | (0xFF << 200)}, k={2: 9}, mem={16: (16, pack(memv, 32))})
                m.step(dec(mod, [0x62, 0xE1, 0x7D, 0x0A, 0x6F, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], pack(model(old, memv, 9, 0), 32))
                old = list(range(32)); memv = [100 + i for i in range(32)]; km = 0xA5A5A5A5
                m = machine(mod, zmm={25: pack(old, 8)}, k={3: km}, regs={1: 0, 8: 0}, mem={32: (32, pack(memv, 8))})
                m.step(dec(mod, [0x62, 0x21, 0x7F, 0xAB, 0x6F, 0x4C, 0x81, 0x01]))
                self.assertEqual(m.zmm[25], pack(model(old, memv, km, 1), 8))
if __name__ == "__main__":
    unittest.main()
