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
def model(idx, tab, mem, k, z, merge):
    lanes = len(idx); out = []
    for i in range(lanes):
        if (k >> i) & 1:
            s = idx[i] & (2 * lanes - 1)
            out.append(tab[s] if s < lanes else mem[s - lanes])
        else:
            out.append(0 if z else merge[i])
    return out

class MaskedMemDestAbove15Vperm(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0xE5, 0x4A, 0x76, 0x48, 0x01], "vpermi2q", 17, ("m", 0, None, 1, 64, False), 64, 802, 7),
                    ([0x62, 0xE2, 0x65, 0x4A, 0x7D, 0x48, 0x01], "vpermt2b", 17, ("m", 0, None, 1, 64, False), 64, 866, 7),
                    ([0x62, 0xE2, 0xE5, 0x4A, 0x7D, 0x48, 0x01], "vpermt2w", 17, ("m", 0, None, 1, 64, False), 64, 930, 7),
                    ([0x62, 0x22, 0x65, 0xA3, 0x7D, 0x4C, 0x81, 0x01], "vpermt2b", 25, ("m", 1, 8, 4, 32, False), 32, 4955, 8),
                    ([0x62, 0xE2, 0xE5, 0x0A, 0x76, 0x48, 0x01], "vpermi2q", 17, ("m", 0, None, 1, 16, False), 16, 770, 7),
                    ([0x62, 0xE2, 0x65, 0x0A, 0x7D, 0x48, 0x01], "vpermt2b", 17, ("m", 0, None, 1, 16, False), 16, 834, 7),
                    ([0x62, 0x62, 0xFD, 0x8F, 0x7D, 0x38], "vpermt2w", 31, ("m", 0, None, 1, 0, False), 16, 143, 6),
                    ([0x62, 0x62, 0xFD, 0xCF, 0x76, 0x38], "vpermi2q", 31, ("m", 0, None, 1, 0, False), 64, 47, 6),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0x65, 0x4A, 0x7D, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE0), (1, 0xE1),
                                 (2, 0x64), (2, 0x66), (2, 0x61),
                                 (3, 0x48), (3, 0x5A), (3, 0x6A), (4, 0x7C),
                                 (4, 0x7E), (4, 0x75), (4, 0x76), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpermi2q zmm17{k2=0xA5}, zmm3, [rax+64] merging, index in dest, merge=index
                idx = [i * 7 + 100 for i in range(8)]; tab = [500 + i for i in range(8)]; memv = [600 + i for i in range(8)]
                m = machine(mod, zmm={17: pack(idx, 64), 3: pack(tab, 64)}, k={2: 0xA5}, mem={64: (64, pack(memv, 64))})
                m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x4A, 0x76, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], pack(model(idx, tab, memv, 0xA5, 0, idx), 64))
                self.assertEqual(m.xmm[17], pack(model(idx, tab, memv, 0xA5, 0, idx), 64) & ((1 << 128) - 1))
                # vpermt2b zmm17{k2}, zmm3, [rax+64] merging, dest=first table, index in zmm3, merge=table
                tab = list(range(64)); idx = [(i * 37 + 200) & 0xFF for i in range(64)]; memv = [100 + i for i in range(64)]; k = 0xA5A5A5A5A5A5A5A5
                m = machine(mod, zmm={17: pack(tab, 8), 3: pack(idx, 8)}, k={2: k}, mem={64: (64, pack(memv, 8))})
                m.step(dec(mod, [0x62, 0xE2, 0x65, 0x4A, 0x7D, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], pack(model(idx, tab, memv, k, 0, tab), 8))
                # vpermt2b ymm25{k3=5}{z}, ymm19, [rcx+r8*4+32] zeroing, dest=table, index in ymm19
                tab = [10 + i for i in range(32)]; idx = [(i * 11 + 40) & 0xFF for i in range(32)]; memv = [100 + i for i in range(32)]
                m = machine(mod, zmm={25: pack(tab, 8), 19: pack(idx, 8)}, k={3: 5}, regs={1: 0, 8: 0}, mem={32: (32, pack(memv, 8))})
                m.step(dec(mod, [0x62, 0x22, 0x65, 0xA3, 0x7D, 0x4C, 0x81, 0x01]))
                self.assertEqual(m.zmm[25], pack(model(idx, tab, memv, 5, 1, tab), 8))
                # vpermi2q xmm17{k2=1}, xmm3, [rax+16] merging, upper zeroed, merge=index
                idx = [0, 3]; tab = [10, 11]; memv = [20, 21]
                m = machine(mod, zmm={17: pack(idx, 64) | (0xFF << 200), 3: pack(tab, 64)}, k={2: 1}, mem={16: (16, pack(memv, 64))})
                m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x0A, 0x76, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], pack(model(idx, tab, memv, 1, 0, idx), 64))
                # vpermt2w xmm31{k7=3}{z}, xmm0, [rax] zeroing, dest=table, index in xmm0
                tab = [100 + i for i in range(8)]; idx = [0, 9, 15, 8, 7, 16, 3, 4]; memv = [200 + i for i in range(8)]
                m = machine(mod, zmm={31: pack(tab, 16), 0: pack(idx, 16)}, k={7: 3}, mem={0: (16, pack(memv, 16))})
                m.step(dec(mod, [0x62, 0x62, 0xFD, 0x8F, 0x7D, 0x38]))
                self.assertEqual(m.zmm[31], pack(model(idx, tab, memv, 3, 1, tab), 16))
                # vpermi2q zmm31{k7=0x81}{z}, zmm0, [rax] zeroing
                idx = [i * 5 + 9 for i in range(8)]; tab = [700 + i for i in range(8)]; memv = [800 + i for i in range(8)]
                m = machine(mod, zmm={31: pack(idx, 64), 0: pack(tab, 64)}, k={7: 0x81}, mem={0: (64, pack(memv, 64))})
                m.step(dec(mod, [0x62, 0x62, 0xFD, 0xCF, 0x76, 0x38]))
                self.assertEqual(m.zmm[31], pack(model(idx, tab, memv, 0x81, 1, idx), 64))
if __name__ == "__main__":
    unittest.main()
