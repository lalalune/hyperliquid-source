import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import consensus_signer_front_115  # noqa: E402
import evm_keccak_ripemd_115  # noqa: E402
import hl_storage_owned_home_path_115  # noqa: E402
import action_timed_router_115  # noqa: E402
import action_wire_nonce_admission_115  # noqa: E402
MODULES = [consensus_signer_front_115, evm_keccak_ripemd_115, hl_storage_owned_home_path_115, action_timed_router_115, action_wire_nonce_admission_115]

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

SV = [0x8000, 0x7FFF, 0xFFFF, 0x0000, 0x0001, 0xFFFE, 0x4000, 0xC000]
MV = [0x7FFF, 0x8000, 0x0001, 0xFFFF, 0xFFFE, 0x0001, 0xC000, 0x4000]
SRC_W = [(SV[i % 8] + i // 8) & 0xFFFF for i in range(32)]
MEM_W = [(MV[i % 8] - i // 8) & 0xFFFF for i in range(32)]
OLD_W = [0xA500 + i for i in range(32)]
def packw(w): return sum(x << (16 * i) for i, x in enumerate(w))

def model(kind, mask, width, zero):
    out = [0] * 32
    sg = lambda x: x - 0x10000 if x & 0x8000 else x
    for i in range(width // 2):
        if (mask >> i) & 1:
            a, b = SRC_W[i], MEM_W[i]
            out[i] = max(a, b) if kind == 0 else (min(a, b, key=sg) if kind == 1 else max(a, b, key=sg))
        elif not zero:
            out[i] = OLD_W[i]
    return packw(out)

class MaskedMemDestAbove15VpmaxuwVpminswVpmaxsw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x6D, 0x02, 0x3E, 0x48, 0x04], "vpmaxuw", 17, ("m", 0, None, 1, 64, False), 16, 2 | 18 << 8, 7),
                    ([0x62, 0x22, 0x2D, 0xA3, 0x3E, 0x4C, 0x81, 0x02], "vpmaxuw", 25, ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16 | 26 << 8, 8),
                    ([0x62, 0x62, 0x0D, 0xC7, 0x3E, 0x38], "vpmaxuw", 31, ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32 | 30 << 8, 6),
                    ([0x62, 0xE1, 0x7D, 0x09, 0xEA, 0x00], "vpminsw", 16, ("m", 0, None, 1, 0, False), 16, 1 | 64, 6),
                    ([0x62, 0xE1, 0x55, 0x2A, 0xEE, 0x48, 0x01], "vpmaxsw", 17, ("m", 0, None, 1, 32, False), 32, 2 | 16 | 128 | 5 << 8, 7),
                    ([0x62, 0xE1, 0x55, 0x4A, 0xEE, 0x48, 0x01], "vpmaxsw", 17, ("m", 0, None, 1, 64, False), 64, 2 | 32 | 128 | 5 << 8, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0x6D, 0x02, 0x3E, 0x48, 0x04]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE1), (1, 0xE3), (1, 0xE0),
                                 (2, 0xED), (2, 0x6C), (2, 0x6E), (2, 0x69),
                                 (3, 0x12), (3, 0x00), (3, 0x62),
                                 (4, 0x3F), (4, 0xEA), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpmaxuw xmm17{k2=0x5A}, xmm18, [rax+64] merging
                m = machine(mod, zmm={17: packw(OLD_W[:8]) | (0xFF << 200), 18: packw(SRC_W[:8])},
                            k={2: 0x5A}, mem={64: (16, packw(MEM_W[:8]))})
                m.step(dec(mod, [0x62, 0xE2, 0x6D, 0x02, 0x3E, 0x48, 0x04]))
                self.assertEqual(m.zmm[17], model(0, 0x5A, 16, False))
                self.assertEqual(m.xmm[17], model(0, 0x5A, 16, False))
                # vpmaxuw ymm25{k3=0x0FF0}{z}, ymm26, SIB mem zeroing
                m = machine(mod, zmm={25: packw(OLD_W[:16]), 26: packw(SRC_W[:16])},
                            k={3: 0x0FF0}, regs={1: 0, 8: 0}, mem={64: (32, packw(MEM_W[:16]))})
                m.step(dec(mod, [0x62, 0x22, 0x2D, 0xA3, 0x3E, 0x4C, 0x81, 0x02]))
                self.assertEqual(m.zmm[25], model(0, 0x0FF0, 32, True))
                # vpmaxuw zmm31{k7}{z}, zmm30, [rax] zeroing
                m = machine(mod, zmm={31: packw(OLD_W), 30: packw(SRC_W)},
                            k={7: 0xA55AA55A}, mem={0: (64, packw(MEM_W))})
                m.step(dec(mod, [0x62, 0x62, 0x0D, 0xC7, 0x3E, 0x38]))
                self.assertEqual(m.zmm[31], model(0, 0xA55AA55A, 64, True))
                # vpminsw xmm16{k1=0xA5}, xmm0, [rax] merging
                m = machine(mod, zmm={16: packw(OLD_W[:8]), 0: packw(SRC_W[:8])},
                            k={1: 0xA5}, mem={0: (16, packw(MEM_W[:8]))})
                m.step(dec(mod, [0x62, 0xE1, 0x7D, 0x09, 0xEA, 0x00]))
                self.assertEqual(m.zmm[16], model(1, 0xA5, 16, False))
                # vpmaxsw ymm17{k2=0x3C}, ymm5, [rax+32] merging
                m = machine(mod, zmm={17: packw(OLD_W[:16]), 5: packw(SRC_W[:16])},
                            k={2: 0x3C}, mem={32: (32, packw(MEM_W[:16]))})
                m.step(dec(mod, [0x62, 0xE1, 0x55, 0x2A, 0xEE, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(2, 0x3C, 32, False))
                # vpmaxsw zmm17{k2=0x8005}, zmm5, [rax+64] merging
                m = machine(mod, zmm={17: packw(OLD_W), 5: packw(SRC_W)},
                            k={2: 0x8005}, mem={64: (64, packw(MEM_W))})
                m.step(dec(mod, [0x62, 0xE1, 0x55, 0x4A, 0xEE, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(2, 0x8005, 64, False))
                # vpminsw zmm20{k5}, zmm21, rip-rel decode check
                row = dec(mod, [0x62, 0xE1, 0x55, 0x45, 0xEA, 0x25, 0x10, 0, 0, 0])
                self.assertEqual((row.op, row.a, row.width), ("vpminsw", ("x", 20), 64))
if __name__ == "__main__":
    unittest.main()
