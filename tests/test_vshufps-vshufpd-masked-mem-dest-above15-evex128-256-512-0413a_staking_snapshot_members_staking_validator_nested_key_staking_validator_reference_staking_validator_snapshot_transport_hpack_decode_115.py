import struct, sys, unittest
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

def pack(vals, bits):
    return sum((v & ((1 << bits) - 1)) << (bits * i) for i, v in enumerate(vals))

def shuffle_ps(src, mem, imm):
    out = []
    for lane in range(len(src)):
        j = lane % 4
        sel = (imm >> (2 * j)) & 3
        out.append((src if j < 2 else mem)[(lane // 4) * 4 + sel])
    return out

def shuffle_pd(src, mem, imm):
    return [(src if i % 2 == 0 else mem)[(i & ~1) + ((imm >> i) & 1)]
            for i in range(len(src))]

class MaskedMemDestAbove15Vshuf(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x64, 0x4A, 0xC6, 0x48, 0x01, 0x1B], "vshufps", 17, ("m", 0, None, 1, 64, False), 64, 221986, 8),
                    ([0x62, 0x21, 0xE5, 0xA3, 0xC6, 0x4C, 0x81, 0x01, 0x5A], "vshufpd", 25, ("m", 1, 8, 4, 32, False), 32, 742235, 9),
                    ([0x62, 0xE1, 0xE5, 0x0A, 0xC6, 0x48, 0x01, 0x01], "vshufpd", 17, ("m", 0, None, 1, 16, False), 16, 9026, 8),
                    ([0x62, 0x61, 0x7C, 0x8F, 0xC6, 0x38, 0xFF], "vshufps", 31, ("m", 0, None, 1, 0, False), 16, 2088975, 7),
                    ([0x62, 0xE1, 0xE5, 0x4A, 0xC6, 0x48, 0x01, 0xE4], "vshufpd", 17, ("m", 0, None, 1, 64, False), 64, 1868642, 8),
                    ([0x62, 0x21, 0x64, 0xA3, 0xC6, 0x4C, 0x81, 0x01, 0x1B], "vshufps", 25, ("m", 1, 8, 4, 32, False), 32, 226075, 9),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0x64, 0x4A, 0xC6, 0x48, 0x01, 0x1B]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE3), (1, 0xE0), (1, 0xE2),
                                 (2, 0xE4), (2, 0x65), (2, 0x60), (2, 0x66),
                                 (3, 0x48), (3, 0x5A), (3, 0x6A), (4, 0xC7),
                                 (4, 0x70), (4, 0x0C), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vshufps zmm17{k2}, zmm3, [rax+64], 0x1b merging, per-dword mask
                dest = [900 + i for i in range(16)]
                srcv = [0x1000 + i for i in range(16)]
                memv = [0x2000 + i for i in range(16)]
                k = 0xA5A5
                m = machine(mod, zmm={17: pack(dest, 32), 3: pack(srcv, 32)}, k={2: k}, mem={64: (64, pack(memv, 32))})
                m.step(dec(mod, [0x62, 0xE1, 0x64, 0x4A, 0xC6, 0x48, 0x01, 0x1B]))
                got = shuffle_ps(srcv, memv, 0x1B)
                want = [got[i] if (k >> i) & 1 else dest[i] for i in range(16)]
                self.assertEqual(m.zmm[17], pack(want, 32))
                self.assertEqual(m.xmm[17], pack(want, 32) & ((1 << 128) - 1))
                # vshufpd ymm25{k3=0x5A}{z}, ymm19, [rcx+r8*4+32], 0x5a zeroing, per-qword mask
                srcq = [0x1000 + i for i in range(4)]
                memq = [0x2000 + i for i in range(4)]
                m = machine(mod, zmm={25: pack([1] * 4, 64), 19: pack(srcq, 64)}, k={3: 0x5A}, regs={1: 0, 8: 0}, mem={32: (32, pack(memq, 64))})
                m.step(dec(mod, [0x62, 0x21, 0xE5, 0xA3, 0xC6, 0x4C, 0x81, 0x01, 0x5A]))
                got = shuffle_pd(srcq, memq, 0x5A)
                self.assertEqual(m.zmm[25], pack([got[i] if (0x5A >> i) & 1 else 0 for i in range(4)], 64))
                # vshufpd xmm17{k2=1}, xmm3, [rax+16], 1 merging, per-qword mask, upper zeroed
                srcq = [0x8000000000000000, 0x0123456789ABCDEF]
                memq = [0xFEDCBA9876543210, 0x1111111111111111]
                m = machine(mod, zmm={17: pack([7, 8], 64) | (0xFF << 200), 3: pack(srcq, 64)}, k={2: 1}, mem={16: (16, pack(memq, 64))})
                m.step(dec(mod, [0x62, 0xE1, 0xE5, 0x0A, 0xC6, 0x48, 0x01, 0x01]))
                self.assertEqual(m.zmm[17], pack([shuffle_pd(srcq, memq, 1)[0], 8], 64))
                # vshufps xmm31{k7=3}{z}, xmm0, [rax], 255 zeroing
                srcw = [0xABCD1234, 0x12345678, 0xFFFFFFFF, 0]
                memw = [0x56789ABC, 0x9ABCDEF0, 0x0F0F0F0F, 0xFFFFFFFF]
                m = machine(mod, zmm={31: pack([1] * 4, 32), 0: pack(srcw, 32)}, k={7: 3}, mem={0: (16, pack(memw, 32))})
                m.step(dec(mod, [0x62, 0x61, 0x7C, 0x8F, 0xC6, 0x38, 0xFF]))
                got = shuffle_ps(srcw, memw, 255)
                self.assertEqual(m.zmm[31], pack([got[0], got[1], 0, 0], 32))
                # vshufpd zmm17{k2=0x81}, zmm3, [rax+64], 0xe4 merging, per-qword mask
                srcq = [0x1000 + i for i in range(8)]
                memq = [0x2000 + i for i in range(8)]
                destq = list(range(8))
                m = machine(mod, zmm={17: pack(destq, 64), 3: pack(srcq, 64)}, k={2: 0x81}, mem={64: (64, pack(memq, 64))})
                m.step(dec(mod, [0x62, 0xE1, 0xE5, 0x4A, 0xC6, 0x48, 0x01, 0xE4]))
                got = shuffle_pd(srcq, memq, 0xE4)
                self.assertEqual(m.zmm[17], pack([got[i] if (0x81 >> i) & 1 else destq[i] for i in range(8)], 64))
if __name__ == "__main__":
    unittest.main()
