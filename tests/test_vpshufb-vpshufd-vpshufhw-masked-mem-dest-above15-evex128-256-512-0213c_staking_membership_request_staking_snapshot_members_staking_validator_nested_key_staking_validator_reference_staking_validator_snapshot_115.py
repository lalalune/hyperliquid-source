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

def packb(vals): return sum((v & 0xFF) << (8 * i) for i, v in enumerate(vals))
def packw(vals): return sum((v & 0xFFFF) << (16 * i) for i, v in enumerate(vals))
def packd(vals): return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(vals))

class MaskedMemDestAbove15Vpshuf(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x65, 0x4A, 0x00, 0x48, 0x01], "vpshufb", 17, ("m", 0, None, 1, 64, False), 64, 802, 7),
                    ([0x62, 0x22, 0x65, 0xA3, 0x00, 0x4C, 0x81, 0x01], "vpshufb", 25, ("m", 1, 8, 4, 32, False), 32, 4891, 8),
                    ([0x62, 0x62, 0x7D, 0x8F, 0x00, 0x38], "vpshufb", 31, ("m", 0, None, 1, 0, False), 16, 15, 6),
                    ([0x62, 0xE1, 0x7D, 0x4A, 0x70, 0x48, 0x01, 0x1B], "vpshufd", 17, ("m", 0, None, 1, 64, False), 64, 221282, 8),
                    ([0x62, 0x21, 0x7D, 0xAB, 0x70, 0x4C, 0x81, 0x01, 0xE4], "vpshufd", 25, ("m", 1, 8, 4, 32, False), 32, 1867867, 9),
                    ([0x62, 0x61, 0x7D, 0x8F, 0x70, 0x38, 0x93], "vpshufd", 31, ("m", 0, None, 1, 0, False), 16, 1204303, 7),
                    ([0x62, 0xE1, 0x7E, 0x4A, 0x70, 0x48, 0x01, 0x1B], "vpshufhw", 17, ("m", 0, None, 1, 64, False), 64, 221346, 8),
                    ([0x62, 0x21, 0x7E, 0xAB, 0x70, 0x4C, 0x81, 0x01, 0xE4], "vpshufhw", 25, ("m", 1, 8, 4, 32, False), 32, 1867931, 9),
                    ([0x62, 0x61, 0x7E, 0x8F, 0x70, 0x38, 0x93], "vpshufhw", 31, ("m", 0, None, 1, 0, False), 16, 1204367, 7),
                    ([0x62, 0xE1, 0x7D, 0x0A, 0x70, 0x48, 0x01, 0x39], "vpshufd", 17, ("m", 0, None, 1, 16, False), 16, 467010, 8),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0x65, 0x4A, 0x00, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE1), (1, 0xE3), (2, 0x64),
                                 (2, 0x66), (2, 0xE5), (2, 0x61), (3, 0x48),
                                 (3, 0x5A), (3, 0x6A), (4, 0x01), (4, 0x70),
                                 (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                based = [0x62, 0xE1, 0x7D, 0x4A, 0x70, 0x48, 0x01, 0x1B]
                for idx, val in [(1, 0xE2), (2, 0x75), (2, 0x7C), (3, 0x42),
                                 (4, 0x71), (5, 0xC8)]:
                    b = list(based); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpshufb zmm17{k2}, zmm3, [rax+64] merging, per-byte mask, index high bit zeroes
                dest = list(range(64)); srcv = [100 + i for i in range(64)]
                idx = [(0x80 | (i & 15)) if i % 3 == 0 else ((i * 5) & 15) for i in range(64)]
                k = 0xA5A5A5A5A5A5A5A5
                m = machine(mod, zmm={17: packb(dest), 3: packb(srcv)}, k={2: k}, mem={64: (64, packb(idx))})
                m.step(dec(mod, [0x62, 0xE2, 0x65, 0x4A, 0x00, 0x48, 0x01]))
                shuf = [0 if idx[i] & 0x80 else srcv[(i // 16) * 16 + (idx[i] & 15)] for i in range(64)]
                want = [shuf[i] if (k >> i) & 1 else dest[i] for i in range(64)]
                self.assertEqual(m.zmm[17], packb(want))
                self.assertEqual(m.xmm[17], packb(want) & ((1 << 128) - 1))
                # vpshufb ymm25{k3}{z}, ymm19, [rcx+r8*4+32] zeroing, source above 15
                srcy = [50 + i for i in range(32)]; idxy = [(i * 7) & 15 for i in range(32)]
                m = machine(mod, zmm={25: packb([1] * 32), 19: packb(srcy)}, k={3: 0x12345678}, regs={1: 0, 8: 0}, mem={32: (32, packb(idxy))})
                m.step(dec(mod, [0x62, 0x22, 0x65, 0xA3, 0x00, 0x4C, 0x81, 0x01]))
                shy = [srcy[(i // 16) * 16 + idxy[i]] for i in range(32)]
                self.assertEqual(m.zmm[25], packb([shy[i] if (0x12345678 >> i) & 1 else 0 for i in range(32)]))
                # vpshufd zmm17{k2=0x8005}, [rax+64], 0x1b merging, per-dword mask
                srcd = [1000 + i for i in range(16)]; destd = list(range(16))
                m = machine(mod, zmm={17: packd(destd)}, k={2: 0x8005}, mem={64: (64, packd(srcd))})
                m.step(dec(mod, [0x62, 0xE1, 0x7D, 0x4A, 0x70, 0x48, 0x01, 0x1B]))
                shd = [srcd[(i // 4) * 4 + ((0x1B >> (2 * (i % 4))) & 3)] for i in range(16)]
                self.assertEqual(m.zmm[17], packd([shd[i] if (0x8005 >> i) & 1 else destd[i] for i in range(16)]))
                # vpshufd xmm17{k2=3}, [rax+16], 0x39 merging, upper zeroed
                m = machine(mod, zmm={17: packd([1, 2, 3, 4]) | (0xFF << 200)}, k={2: 3}, mem={16: (16, packd([111, 222, 333, 444]))})
                m.step(dec(mod, [0x62, 0xE1, 0x7D, 0x0A, 0x70, 0x48, 0x01, 0x39]))
                self.assertEqual(m.zmm[17], packd([222, 333, 3, 4]))
                # vpshufhw ymm25{k3=0xA5A5}{z}, [rcx+r8*4+32], 0xe4 zeroing, per-word mask
                srcw = [1000 + i for i in range(16)]
                m = machine(mod, zmm={25: packw(list(range(16)))}, k={3: 0xA5A5}, regs={1: 0, 8: 0}, mem={32: (32, packw(srcw))})
                m.step(dec(mod, [0x62, 0x21, 0x7E, 0xAB, 0x70, 0x4C, 0x81, 0x01, 0xE4]))
                shw = []
                for i in range(16):
                    j = i % 8
                    shw.append(srcw[i] if j < 4 else srcw[(i // 8) * 8 + 4 + ((0xE4 >> (2 * (j - 4))) & 3)])
                self.assertEqual(m.zmm[25], packw([shw[i] if (0xA5A5 >> i) & 1 else 0 for i in range(16)]))
                # vpshufhw xmm31{k7=0x5a}{z}, [rax], 0x93 zeroing, low words copied
                m = machine(mod, zmm={31: packw([1] * 8)}, k={7: 0x5A}, mem={0: (16, packw(srcw[:8]))})
                m.step(dec(mod, [0x62, 0x61, 0x7E, 0x8F, 0x70, 0x38, 0x93]))
                shx = [srcw[i] if i < 4 else srcw[4 + ((0x93 >> (2 * (i - 4))) & 3)] for i in range(8)]
                self.assertEqual(m.zmm[31], packw([shx[i] if (0x5A >> i) & 1 else 0 for i in range(8)]))
if __name__ == "__main__":
    unittest.main()
