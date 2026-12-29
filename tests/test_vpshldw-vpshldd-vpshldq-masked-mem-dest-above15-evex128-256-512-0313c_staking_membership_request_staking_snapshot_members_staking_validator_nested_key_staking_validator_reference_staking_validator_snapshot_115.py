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

def pack(vals, bits):
    return sum((v & ((1 << bits) - 1)) << (bits * i) for i, v in enumerate(vals))

def funnel(src, mem, bits, imm):
    return [((src[i] << (imm & (bits - 1))) | (mem[i] >> (bits - (imm & (bits - 1))))) & ((1 << bits) - 1)
            for i in range(len(src))]

class MaskedMemDestAbove15Vpshld(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE3, 0xE5, 0x4A, 0x70, 0x48, 0x01, 0x05], "vpshldw", 17, ("m", 0, None, 1, 64, False), 64, 41762, 8),
                    ([0x62, 0x23, 0x65, 0xA3, 0x71, 0x4C, 0x81, 0x01, 0x09], "vpshldd", 25, ("m", 1, 8, 4, 32, False), 32, 78683, 9),
                    ([0x62, 0xE3, 0xE5, 0x0A, 0x71, 0x48, 0x01, 0x11], "vpshldq", 17, ("m", 0, None, 1, 16, False), 16, 140162, 8),
                    ([0x62, 0x63, 0xFD, 0x8F, 0x70, 0x38, 0xFF], "vpshldw", 31, ("m", 0, None, 1, 0, False), 16, 2088975, 7),
                    ([0x62, 0xE3, 0x65, 0x4A, 0x71, 0x48, 0x01, 0x1F], "vpshldd", 17, ("m", 0, None, 1, 64, False), 64, 254818, 8),
                    ([0x62, 0xE3, 0xE5, 0x4A, 0x71, 0x48, 0x01, 0x3F], "vpshldq", 17, ("m", 0, None, 1, 64, False), 64, 517026, 8),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE3, 0xE5, 0x4A, 0x70, 0x48, 0x01, 0x05]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE0), (1, 0xE1),
                                 (2, 0x65), (2, 0xE4), (2, 0xE6), (2, 0xE1),
                                 (3, 0x48), (3, 0x5A), (3, 0x6A), (4, 0x72),
                                 (4, 0x74), (4, 0x73), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpshldw zmm17{k2}, zmm3, [rax+64], 5 merging, per-word mask
                dest = [900 + i for i in range(32)]
                srcv = [(0x8000 + i * 257) & 0xFFFF for i in range(32)]
                memv = [(0x1234 + i * 111) & 0xFFFF for i in range(32)]
                k = 0xA5A5A5A5
                m = machine(mod, zmm={17: pack(dest, 16), 3: pack(srcv, 16)}, k={2: k}, mem={64: (64, pack(memv, 16))})
                m.step(dec(mod, [0x62, 0xE3, 0xE5, 0x4A, 0x70, 0x48, 0x01, 0x05]))
                got = funnel(srcv, memv, 16, 5)
                want = [got[i] if (k >> i) & 1 else dest[i] for i in range(32)]
                self.assertEqual(m.zmm[17], pack(want, 16))
                self.assertEqual(m.xmm[17], pack(want, 16) & ((1 << 128) - 1))
                # vpshldd ymm25{k3=0x5A}{z}, ymm19, [rcx+r8*4+32], 9 zeroing, per-dword mask
                srcd = [(0x80000000 + i * 0x01010101) & 0xFFFFFFFF for i in range(8)]
                memd = [(0x12345678 + i * 99991) & 0xFFFFFFFF for i in range(8)]
                m = machine(mod, zmm={25: pack([1] * 8, 32), 19: pack(srcd, 32)}, k={3: 0x5A}, regs={1: 0, 8: 0}, mem={32: (32, pack(memd, 32))})
                m.step(dec(mod, [0x62, 0x23, 0x65, 0xA3, 0x71, 0x4C, 0x81, 0x01, 0x09]))
                got = funnel(srcd, memd, 32, 9)
                self.assertEqual(m.zmm[25], pack([got[i] if (0x5A >> i) & 1 else 0 for i in range(8)], 32))
                # vpshldq xmm17{k2=1}, xmm3, [rax+16], 17 merging, per-qword mask, upper zeroed
                srcq = [0x8000000000000000, 0x0123456789ABCDEF]
                memq = [0xFEDCBA9876543210, 0x1111111111111111]
                m = machine(mod, zmm={17: pack([7, 8], 64) | (0xFF << 200), 3: pack(srcq, 64)}, k={2: 1}, mem={16: (16, pack(memq, 64))})
                m.step(dec(mod, [0x62, 0xE3, 0xE5, 0x0A, 0x71, 0x48, 0x01, 0x11]))
                self.assertEqual(m.zmm[17], pack([funnel(srcq, memq, 64, 17)[0], 8], 64))
                # vpshldw xmm31{k7=3}{z}, xmm0, [rax], 255 zeroing, count masked to 15
                srcw = [0xABCD, 0x1234, 0xFFFF, 0, 1, 2, 3, 4]
                memw = [0x5678, 0x9ABC, 0x0F0F, 0xFFFF, 5, 6, 7, 8]
                m = machine(mod, zmm={31: pack([1] * 8, 16), 0: pack(srcw, 16)}, k={7: 3}, mem={0: (16, pack(memw, 16))})
                m.step(dec(mod, [0x62, 0x63, 0xFD, 0x8F, 0x70, 0x38, 0xFF]))
                got = funnel(srcw, memw, 16, 255)
                self.assertEqual(m.zmm[31], pack([got[0], got[1]] + [0] * 6, 16))
                # vpshldq zmm17{k2=0x81}, zmm3, [rax+64], 63 merging, per-qword mask
                srcq = [(0x8000000000000000 + i * 0x0101010101010101) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
                memq = [(0x0123456789ABCDEF + i * 999999937) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
                destq = list(range(8))
                m = machine(mod, zmm={17: pack(destq, 64), 3: pack(srcq, 64)}, k={2: 0x81}, mem={64: (64, pack(memq, 64))})
                m.step(dec(mod, [0x62, 0xE3, 0xE5, 0x4A, 0x71, 0x48, 0x01, 0x3F]))
                got = funnel(srcq, memq, 64, 63)
                self.assertEqual(m.zmm[17], pack([got[i] if (0x81 >> i) & 1 else destq[i] for i in range(8)], 64))
if __name__ == "__main__":
    unittest.main()
