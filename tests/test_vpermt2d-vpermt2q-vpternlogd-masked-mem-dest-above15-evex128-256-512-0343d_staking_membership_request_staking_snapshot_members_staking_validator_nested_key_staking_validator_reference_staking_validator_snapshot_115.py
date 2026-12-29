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
def model(idx, tab, mem, k, z):
    lanes = len(idx); out = []
    for i in range(lanes):
        if (k >> i) & 1:
            s = idx[i] & (2 * lanes - 1)
            out.append(tab[s] if s < lanes else mem[s - lanes])
        else:
            out.append(0 if z else tab[i])
    return out
def tern(a, b, c, imm):
    out = 0
    for bit in range(32):
        sel = ((a >> bit & 1) << 2) | ((b >> bit & 1) << 1) | (c >> bit & 1)
        out |= (imm >> sel & 1) << bit
    return out
def tmodel(a, b, c, k, z, imm):
    return [tern(a[i], b[i], c[i], imm) if (k >> i) & 1 else (0 if z else a[i]) for i in range(len(a))]

class MaskedMemDestAbove15PermTern(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x65, 0x4A, 0x7E, 0x48, 0x01], "vpermt2d", 17, ("m", 0, None, 1, 64, False), 64, 802, 7),
                    ([0x62, 0xE2, 0xE5, 0x4A, 0x7E, 0x48, 0x01], "vpermt2q", 17, ("m", 0, None, 1, 64, False), 64, 866, 7),
                    ([0x62, 0xE3, 0x65, 0x4A, 0x25, 0x48, 0x01, 0x96], "vpternlogd", 17, ("m", 0, None, 1, 64, False), 64, 1229730, 8),
                    ([0x62, 0x23, 0x65, 0xA3, 0x25, 0x4C, 0x81, 0x01, 0x3C], "vpternlogd", 25, ("m", 1, 8, 4, 32, False), 32, 496539, 9),
                    ([0x62, 0xE2, 0x65, 0x0A, 0x7E, 0x48, 0x01], "vpermt2d", 17, ("m", 0, None, 1, 16, False), 16, 770, 7),
                    ([0x62, 0x62, 0xFD, 0x8F, 0x7E, 0x38], "vpermt2q", 31, ("m", 0, None, 1, 0, False), 16, 79, 6),
                    ([0x62, 0x63, 0x7D, 0x8F, 0x25, 0x38, 0xFF], "vpternlogd", 31, ("m", 0, None, 1, 0, False), 16, 2089103, 7),
                    ([0x62, 0x63, 0x7D, 0xCF, 0x25, 0x38, 0x00], "vpternlogd", 31, ("m", 0, None, 1, 0, False), 64, 175, 7),
                    ([0x62, 0x22, 0x65, 0xA3, 0x7E, 0x4C, 0x81, 0x01], "vpermt2d", 25, ("m", 1, 8, 4, 32, False), 32, 4891, 8),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0x65, 0x4A, 0x7E, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE0), (1, 0xE1),
                                 (2, 0x64), (2, 0x66), (2, 0x61),
                                 (3, 0x48), (3, 0x5A), (3, 0x6A), (4, 0x7D),
                                 (4, 0x7F), (4, 0x76), (4, 0x25), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x62, 0xE3, 0xE5, 0x4A, 0x25, 0x48, 0x01, 0x96])
                bad.append([0x62, 0xE2, 0x65, 0x4A, 0x25, 0x48, 0x01, 0x96])
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                tab = [500 + i for i in range(16)]; idx = [i * 7 + 100 for i in range(16)]; memv = [600 + i for i in range(16)]
                m = machine(mod, zmm={17: pack(tab, 32), 3: pack(idx, 32)}, k={2: 0xA5A5}, mem={64: (64, pack(memv, 32))})
                m.step(dec(mod, [0x62, 0xE2, 0x65, 0x4A, 0x7E, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], pack(model(idx, tab, memv, 0xA5A5, 0), 32))
                tab = [700 + i for i in range(8)]; idx = [i * 5 + 9 for i in range(8)]; memv = [800 + i for i in range(8)]
                m = machine(mod, zmm={17: pack(tab, 64), 3: pack(idx, 64)}, k={2: 0xA5}, mem={64: (64, pack(memv, 64))})
                m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x4A, 0x7E, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], pack(model(idx, tab, memv, 0xA5, 0), 64))
                a = [(0x12345678 * i + 0x9ABCDEF0) & 0xFFFFFFFF for i in range(16)]
                b = [0x0F0F0F0F ^ (i * 2654435761 & 0xFFFFFFFF) for i in range(16)]
                c = [0xAAAAAAAA ^ (i * 97) for i in range(16)]
                m = machine(mod, zmm={17: pack(a, 32), 3: pack(b, 32)}, k={2: 0x5A5A}, mem={64: (64, pack(c, 32))})
                m.step(dec(mod, [0x62, 0xE3, 0x65, 0x4A, 0x25, 0x48, 0x01, 0x96]))
                self.assertEqual(m.zmm[17], pack(tmodel(a, b, c, 0x5A5A, 0, 0x96), 32))
                m = machine(mod, zmm={25: pack(a[:8], 32), 19: pack(b[:8], 32)}, k={3: 5}, regs={1: 0, 8: 0}, mem={32: (32, pack(c[:8], 32))})
                m.step(dec(mod, [0x62, 0x23, 0x65, 0xA3, 0x25, 0x4C, 0x81, 0x01, 0x3C]))
                self.assertEqual(m.zmm[25], pack(tmodel(a[:8], b[:8], c[:8], 5, 1, 0x3C), 32))
                tab = [500 + i for i in range(4)]; idx = [0, 5, 7, 2]; memv = [600 + i for i in range(4)]
                m = machine(mod, zmm={17: pack(tab, 32) | (0xFF << 200), 3: pack(idx, 32)}, k={2: 9}, mem={16: (16, pack(memv, 32))})
                m.step(dec(mod, [0x62, 0xE2, 0x65, 0x0A, 0x7E, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], pack(model(idx, tab, memv, 9, 0), 32))
                self.assertEqual(m.xmm[17], pack(model(idx, tab, memv, 9, 0), 32) & ((1 << 128) - 1))
                m = machine(mod, zmm={31: pack(a[:4], 32), 0: pack(b[:4], 32)}, k={7: 3}, mem={0: (16, pack(c[:4], 32))})
                m.step(dec(mod, [0x62, 0x63, 0x7D, 0x8F, 0x25, 0x38, 0xFF]))
                self.assertEqual(m.zmm[31], pack(tmodel(a[:4], b[:4], c[:4], 3, 1, 0xFF), 32))
                tab = [700 + i for i in range(2)]; idx = [3, 0]; memv = [800 + i for i in range(2)]
                m = machine(mod, zmm={31: pack(tab, 64), 0: pack(idx, 64)}, k={7: 1}, mem={0: (16, pack(memv, 64))})
                m.step(dec(mod, [0x62, 0x62, 0xFD, 0x8F, 0x7E, 0x38]))
                self.assertEqual(m.zmm[31], pack(model(idx, tab, memv, 1, 1), 64))
if __name__ == "__main__":
    unittest.main()
