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
CNT32 = [0, 1, 33, 31, 32, 255, 4, 8, 0, 2, 63, 16, 7, 30, 64, 45]
DATA64 = [0x8000000000000000, 0xFFFFFFFFFFFFFFFF, 0x0123456789ABCDEF, 0xDEADBEEFCAFEBABE] * 2
CNT64 = [0, 1, 63, 64, 65, 127, 8, 7]

def shifted(data, cnts, bits):
    return [0 if cnts[i] >= bits else data[i] >> cnts[i] for i in range(len(cnts))]

class MaskedVpsrlvMemSrcDestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x6D, 0x0A, 0x45, 0x08], ("vpsrlvd", ("x", 17), ("m", 0, None, 1, 0, False), 16, 34, 6)),
                    ([0x62, 0xE2, 0xED, 0x0A, 0x45, 0x08], ("vpsrlvq", ("x", 17), ("m", 0, None, 1, 0, False), 16, 1058, 6)),
                    ([0x62, 0xE2, 0x6D, 0x2A, 0x45, 0x48, 0x01], ("vpsrlvd", ("x", 17), ("m", 0, None, 1, 32, False), 32, 290, 7)),
                    ([0x62, 0x62, 0xED, 0xCF, 0x45, 0x48, 0x01], ("vpsrlvq", ("x", 25), ("m", 0, None, 1, 64, False), 64, 1778, 7)),
                    ([0x62, 0xE2, 0x65, 0x0B, 0x45, 0x50, 0x01], ("vpsrlvd", ("x", 18), ("m", 0, None, 1, 16, False), 16, 51, 7)),
                    ([0x62, 0xE2, 0xE5, 0xAB, 0x45, 0x10], ("vpsrlvq", ("x", 18), ("m", 0, None, 1, 0, False), 32, 1459, 6)),
                    ([0x62, 0x62, 0x65, 0x4B, 0x45, 0x10], ("vpsrlvd", ("x", 26), ("m", 0, None, 1, 0, False), 64, 563, 6)),
                    ([0x62, 0xE2, 0xED, 0x49, 0x45, 0x4C, 0x88, 0x01], ("vpsrlvq", ("x", 17), ("m", 0, 1, 4, 64, False), 64, 1554, 8)),
                ]
                for raw, want in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), want)
                base = [0x62, 0xE2, 0x6D, 0x0A, 0x45, 0x08]
                bad = []
                # dest 0-15, m-mmmm, pp, U, L'L=11, b, V',
                # aaa=0, other opcode, register count source
                for idx, val in [(1, 0xF2), (1, 0xE3), (2, 0x6C), (2, 0x69),
                                 (3, 0x6A), (3, 0x1A), (3, 0x02), (3, 0x08),
                                 (4, 0x46), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpsrlvd zmm17{k2}, zmm2, [rax]; merging,
                # counts 33/45 in masked lanes give zero
                mask = 0x8007
                m = machine(mod, k={2: mask}, zmm={2: pack(DATA32, 32), 17: pack([0xEEEEEEEE] * 16, 32)},
                            mem={0: (64, pack(CNT32, 32))})
                m.step(dec(mod, [0x62, 0xE2, 0x6D, 0x4A, 0x45, 0x08]))
                want = [shifted(DATA32, CNT32, 32)[i] if mask >> i & 1 else 0xEEEEEEEE for i in range(16)]
                self.assertEqual(m.zmm[17], pack(want, 32))
                self.assertEqual(m.xmm[17], pack(want[:4], 32))
                # vpsrlvq ymm18{k3}{z}, ymm3, [rax]; zeroing,
                # count 65 in masked lane 5 gives zero, upper zeroed
                mask = 0xA5
                m = machine(mod, k={3: mask}, zmm={3: pack(DATA64, 64), 18: pack([0xEEEEEEEEEEEEEEEE] * 8, 64)},
                            mem={0: (64, pack(CNT64, 64))})
                m.step(dec(mod, [0x62, 0xE2, 0xE5, 0xAB, 0x45, 0x10]))
                want = [shifted(DATA64, CNT64, 64)[i] if mask >> i & 1 else 0 for i in range(4)]
                self.assertEqual(m.zmm[18], pack(want, 64))
                # vpsrlvd xmm25{k1}, xmm2, [rax]; merging, upper zeroed
                m = machine(mod, k={1: 0x5}, zmm={2: pack(DATA32, 32), 25: pack([0xEEEEEEEE] * 16, 32)},
                            mem={0: (64, pack(CNT32, 32))})
                m.step(dec(mod, [0x62, 0x62, 0x6D, 0x09, 0x45, 0x08]))
                want = [shifted(DATA32, CNT32, 32)[i] if 0x5 >> i & 1 else 0xEEEEEEEE for i in range(4)]
                self.assertEqual(m.zmm[25], pack(want, 32))
                self.assertEqual(m.xmm[25], pack(want, 32))
                # vpsrlvq zmm25{k7}{z}, zmm2, [rax+64] disp8 scaled
                m = machine(mod, k={7: 0xFF}, zmm={2: pack(DATA64, 64), 25: pack([0xEEEEEEEEEEEEEEEE] * 8, 64)},
                            mem={64: (64, pack(CNT64, 64))})
                m.step(dec(mod, [0x62, 0x62, 0xED, 0xCF, 0x45, 0x48, 0x01]))
                self.assertEqual(m.zmm[25], pack(shifted(DATA64, CNT64, 64), 64))
                # mask 0 merging keeps destination; zeroing clears it
                m = machine(mod, k={2: 0}, zmm={2: pack(DATA32, 32), 17: pack([0xEEEEEEEE] * 16, 32)},
                            mem={0: (64, pack(CNT32, 32))})
                m.step(dec(mod, [0x62, 0xE2, 0x6D, 0x4A, 0x45, 0x08]))
                self.assertEqual(m.zmm[17], pack([0xEEEEEEEE] * 16, 32))
                m = machine(mod, k={3: 0}, zmm={3: pack(DATA64, 64), 18: pack([0xEEEEEEEEEEEEEEEE] * 8, 64)},
                            mem={0: (64, pack(CNT64, 64))})
                m.step(dec(mod, [0x62, 0xE2, 0xE5, 0xAB, 0x45, 0x10]))
                self.assertEqual(m.zmm[18], 0)

if __name__ == "__main__":
    unittest.main()
