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
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, k=None, zmm=None, mem=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8; m.zmm = [0] * 32
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (k or {}).items(): m.k[i] = v
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for addr, (count, value) in (mem or {}).items(): m.memory.write(addr, count, value)
    return m

def pack(elems, bits):
    return sum(e << (bits * i) for i, e in enumerate(elems))

DATA32 = [0x80000000, 0xFFFFFFFF, 0x12345678, 0xDEADBEEF] * 4
SUB32 = [1, 2, 0xFFFFFFFF, 0x12345679, 0x80000001, 0, 0xDEADBEEF, 7, 0xFFFFFFFF, 0x10000000, 3, 0xABCDEF01, 0x11111111, 0x22222222, 0x33333333, 0x44444444]
DATA64 = [0x8000000000000000, 0xFFFFFFFFFFFFFFFF, 0x0123456789ABCDEF, 0xDEADBEEFCAFEBABE] * 2
SUB64 = [1, 2, 0xFFFFFFFFFFFFFFFF, 0x0123456789ABCDF0, 0x8000000000000001, 0, 0xDEADBEEFCAFEBABF, 7]

def subbed(data, subs, bits):
    return [(data[i] - subs[i]) & ((1 << bits) - 1) for i in range(len(subs))]

class MaskedVpsubMemSrcDestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x6D, 0x0A, 0xFA, 0x08], ("vpsubd", ("x", 17), ("m", 0, None, 1, 0, False), 16, 34, 6)),
                    ([0x62, 0xE1, 0xED, 0x0A, 0xFB, 0x08], ("vpsubq", ("x", 17), ("m", 0, None, 1, 0, False), 16, 1058, 6)),
                    ([0x62, 0xE1, 0x6D, 0x2A, 0xFA, 0x48, 0x01], ("vpsubd", ("x", 17), ("m", 0, None, 1, 32, False), 32, 290, 7)),
                    ([0x62, 0x61, 0xED, 0xCF, 0xFB, 0x48, 0x01], ("vpsubq", ("x", 25), ("m", 0, None, 1, 64, False), 64, 1778, 7)),
                    ([0x62, 0xE1, 0x65, 0x0B, 0xFA, 0x50, 0x01], ("vpsubd", ("x", 18), ("m", 0, None, 1, 16, False), 16, 51, 7)),
                    ([0x62, 0xE1, 0xE5, 0xAB, 0xFB, 0x10], ("vpsubq", ("x", 18), ("m", 0, None, 1, 0, False), 32, 1459, 6)),
                    ([0x62, 0x61, 0x65, 0x4B, 0xFA, 0x10], ("vpsubd", ("x", 26), ("m", 0, None, 1, 0, False), 64, 563, 6)),
                    ([0x62, 0xE1, 0xED, 0x49, 0xFB, 0x4C, 0x88, 0x01], ("vpsubq", ("x", 17), ("m", 0, 1, 4, 64, False), 64, 1554, 8)),
                ]
                for raw, want in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), want)
                base = [0x62, 0xE1, 0x6D, 0x0A, 0xFA, 0x08]
                bad = []
                # dest 0-15, m-mmmm, pp, U, L'L=11, b, V',
                # aaa=0, W/opcode mismatch, other opcode, register source
                for idx, val in [(1, 0xF1), (1, 0xE2), (2, 0x6C), (2, 0x69),
                                 (3, 0x6A), (3, 0x1A), (3, 0x02), (3, 0x08),
                                 (4, 0xFB), (4, 0x45), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpsubd zmm17{k2}, zmm2, [rax]; merging, wraparound
                mask = 0x8007
                m = machine(mod, k={2: mask}, zmm={2: pack(DATA32, 32), 17: pack([0xEEEEEEEE] * 16, 32)},
                            mem={0: (64, pack(SUB32, 32))})
                m.step(dec(mod, [0x62, 0xE1, 0x6D, 0x4A, 0xFA, 0x08]))
                want = [subbed(DATA32, SUB32, 32)[i] if mask >> i & 1 else 0xEEEEEEEE for i in range(16)]
                self.assertEqual(m.zmm[17], pack(want, 32))
                self.assertEqual(m.xmm[17], pack(want[:4], 32))
                # vpsubq ymm18{k3}{z}, ymm3, [rax]; zeroing, upper zeroed
                mask = 0xA5
                m = machine(mod, k={3: mask}, zmm={3: pack(DATA64, 64), 18: pack([0xEEEEEEEEEEEEEEEE] * 8, 64)},
                            mem={0: (64, pack(SUB64, 64))})
                m.step(dec(mod, [0x62, 0xE1, 0xE5, 0xAB, 0xFB, 0x10]))
                want = [subbed(DATA64, SUB64, 64)[i] if mask >> i & 1 else 0 for i in range(4)]
                self.assertEqual(m.zmm[18], pack(want, 64))
                # vpsubd xmm25{k1}, xmm2, [rax]; merging, upper zeroed
                m = machine(mod, k={1: 0x5}, zmm={2: pack(DATA32, 32), 25: pack([0xEEEEEEEE] * 16, 32)},
                            mem={0: (64, pack(SUB32, 32))})
                m.step(dec(mod, [0x62, 0x61, 0x6D, 0x09, 0xFA, 0x08]))
                want = [subbed(DATA32, SUB32, 32)[i] if 0x5 >> i & 1 else 0xEEEEEEEE for i in range(4)]
                self.assertEqual(m.zmm[25], pack(want, 32))
                self.assertEqual(m.xmm[25], pack(want, 32))
                # vpsubq zmm25{k7}{z}, zmm2, [rax+64] disp8 scaled
                m = machine(mod, k={7: 0xFF}, zmm={2: pack(DATA64, 64), 25: pack([0xEEEEEEEEEEEEEEEE] * 8, 64)},
                            mem={64: (64, pack(SUB64, 64))})
                m.step(dec(mod, [0x62, 0x61, 0xED, 0xCF, 0xFB, 0x48, 0x01]))
                self.assertEqual(m.zmm[25], pack(subbed(DATA64, SUB64, 64), 64))
                # mask 0 merging keeps destination; zeroing clears it
                m = machine(mod, k={2: 0}, zmm={2: pack(DATA32, 32), 17: pack([0xEEEEEEEE] * 16, 32)},
                            mem={0: (64, pack(SUB32, 32))})
                m.step(dec(mod, [0x62, 0xE1, 0x6D, 0x4A, 0xFA, 0x08]))
                self.assertEqual(m.zmm[17], pack([0xEEEEEEEE] * 16, 32))
                m = machine(mod, k={3: 0}, zmm={3: pack(DATA64, 64), 18: pack([0xEEEEEEEEEEEEEEEE] * 8, 64)},
                            mem={0: (64, pack(SUB64, 64))})
                m.step(dec(mod, [0x62, 0xE1, 0xE5, 0xAB, 0xFB, 0x10]))
                self.assertEqual(m.zmm[18], 0)

if __name__ == "__main__":
    unittest.main()
