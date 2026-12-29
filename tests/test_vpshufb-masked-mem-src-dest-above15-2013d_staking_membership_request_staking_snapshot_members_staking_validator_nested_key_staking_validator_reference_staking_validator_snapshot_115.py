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

def pack_bytes(bs):
    return sum(b << (8 * i) for i, b in enumerate(bs))

SRC = [i + 1 for i in range(64)]
CTRL = [i % 16 for i in range(64)]
CTRL[3] = 0x83; CTRL[20] = 0x80; CTRL[40] = 0x8F

def shuffled(width):
    return [0 if CTRL[i] & 0x80 else SRC[(i & ~15) + (CTRL[i] & 15)] for i in range(width)]

class MaskedVpshufbMemSrcDestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x6D, 0x0A, 0x00, 0x08], ("vpshufb", ("x", 17), ("m", 0, None, 1, 0, False), 16, 34, 6)),
                    ([0x62, 0xE2, 0x6D, 0x2A, 0x00, 0x48, 0x01], ("vpshufb", ("x", 17), ("m", 0, None, 1, 32, False), 32, 290, 7)),
                    ([0x62, 0x62, 0x6D, 0xCF, 0x00, 0x48, 0x01], ("vpshufb", ("x", 25), ("m", 0, None, 1, 64, False), 64, 754, 7)),
                    ([0x62, 0xE2, 0x65, 0x0B, 0x00, 0x50, 0x01], ("vpshufb", ("x", 18), ("m", 0, None, 1, 16, False), 16, 51, 7)),
                    ([0x62, 0xE2, 0x65, 0xAB, 0x00, 0x10], ("vpshufb", ("x", 18), ("m", 0, None, 1, 0, False), 32, 435, 6)),
                    ([0x62, 0x62, 0x65, 0x4B, 0x00, 0x10], ("vpshufb", ("x", 26), ("m", 0, None, 1, 0, False), 64, 563, 6)),
                    ([0x62, 0xE2, 0x6D, 0x49, 0x00, 0x4C, 0x88, 0x01], ("vpshufb", ("x", 17), ("m", 0, 1, 4, 64, False), 64, 530, 8)),
                ]
                for raw, want in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), want)
                base = [0x62, 0xE2, 0x6D, 0x0A, 0x00, 0x08]
                bad = []
                # dest 0-15, m-mmmm, pp, W, U, L'L=11, b, V',
                # aaa=0, other opcode, register control source
                for idx, val in [(1, 0xF2), (1, 0xE3), (2, 0x6C), (2, 0xED),
                                 (2, 0x69), (3, 0x6A), (3, 0x1A), (3, 0x02),
                                 (3, 0x08), (4, 0x01), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpshufb zmm17{k2}, zmm2, [rax]; merging
                mask = 0x80050000000000F0
                m = machine(mod, k={2: mask}, zmm={2: pack_bytes(SRC), 17: pack_bytes([0xEE] * 64)},
                            mem={0: (64, pack_bytes(CTRL))})
                m.step(dec(mod, [0x62, 0xE2, 0x6D, 0x4A, 0x00, 0x08]))
                want = [shuffled(64)[i] if mask >> i & 1 else 0xEE for i in range(64)]
                self.assertEqual(m.zmm[17], pack_bytes(want))
                self.assertEqual(m.xmm[17], pack_bytes(want[:16]))
                # vpshufb ymm18{k3}{z}, ymm3, [rax]; zeroing, upper zeroed
                mask = 0xA5A5A5A5
                m = machine(mod, k={3: mask}, zmm={3: pack_bytes(SRC), 18: pack_bytes([0xEE] * 64)},
                            mem={0: (64, pack_bytes(CTRL))})
                m.step(dec(mod, [0x62, 0xE2, 0x65, 0xAB, 0x00, 0x10]))
                want = [shuffled(32)[i] if mask >> i & 1 else 0 for i in range(32)]
                self.assertEqual(m.zmm[18], pack_bytes(want))
                # vpshufb xmm25{k1}, xmm2, [rax]; merging, upper zeroed
                m = machine(mod, k={1: 0x0F0F}, zmm={2: pack_bytes(SRC), 25: pack_bytes([0xEE] * 64)},
                            mem={0: (64, pack_bytes(CTRL))})
                m.step(dec(mod, [0x62, 0x62, 0x6D, 0x09, 0x00, 0x08]))
                want = [shuffled(16)[i] if 0x0F0F >> i & 1 else 0xEE for i in range(16)]
                self.assertEqual(m.zmm[25], pack_bytes(want))
                self.assertEqual(m.xmm[25], pack_bytes(want))
                # mask 0 merging keeps destination; zeroing clears it
                m = machine(mod, k={2: 0}, zmm={2: pack_bytes(SRC), 17: pack_bytes([0xEE] * 64)},
                            mem={0: (64, pack_bytes(CTRL))})
                m.step(dec(mod, [0x62, 0xE2, 0x6D, 0x4A, 0x00, 0x08]))
                self.assertEqual(m.zmm[17], pack_bytes([0xEE] * 64))
                m = machine(mod, k={3: 0}, zmm={3: pack_bytes(SRC), 18: pack_bytes([0xEE] * 64)},
                            mem={0: (64, pack_bytes(CTRL))})
                m.step(dec(mod, [0x62, 0xE2, 0x65, 0xAB, 0x00, 0x10]))
                self.assertEqual(m.zmm[18], 0)

if __name__ == "__main__":
    unittest.main()
