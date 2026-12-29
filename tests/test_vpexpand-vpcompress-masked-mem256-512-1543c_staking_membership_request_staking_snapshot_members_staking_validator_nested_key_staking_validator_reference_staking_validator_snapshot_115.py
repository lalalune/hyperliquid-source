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
    m.regs = [0] * 16; m.xmm = [0] * 16; m.k = [0] * 8; m.zmm = [0] * 16
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (k or {}).items(): m.k[i] = v
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for addr, (count, value) in (mem or {}).items(): m.memory.write(addr, count, value)
    return m

def pack(elems, bits):
    return sum(e << (bits * i) for i, e in enumerate(elems))

class MaskedIntExpandCompress256512Mem(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                r = dec(mod, [0x62, 0xF2, 0x7D, 0x2A, 0x89, 0x08])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vpexpandd", ("x", 1), ("m", 0, None, 1, 0, False), 32, 18, 6))
                r = dec(mod, [0x62, 0xF2, 0xFD, 0xCA, 0x89, 0x48, 0x08])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vpexpandq", ("x", 1), ("m", 0, None, 1, 64, False), 64, 106, 7))
                r = dec(mod, [0x62, 0xF2, 0xFD, 0x2A, 0x8B, 0x48, 0x04])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vpcompressq", ("m", 0, None, 1, 32, False), ("x", 1), 32, 210, 7))
                r = dec(mod, [0x62, 0xF2, 0x7D, 0x4F, 0x8B, 0x08])
                self.assertEqual((r.op, r.width, r.cc), ("vpcompressd", 64, 167))
                base = [0x62, 0xF2, 0x7D, 0x2A, 0x89, 0x08]
                bad = []
                for idx, val in [(1, 0xE2), (1, 0xF3), (2, 0x7C), (2, 0x75), (2, 0x79),
                                 (3, 0x28), (3, 0x68), (3, 0x3A), (3, 0x22), (4, 0x88), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                b = list(base); b[3] = 0xAA; b[4] = 0x8B; bad.append(b)  # z compress store
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpexpandd ymm1{k2}, [rax]; mask A5 merging, old lanes kept
                src = [0x11110000 + i for i in range(4)]
                old = [0xA0000000 + i for i in range(8)]
                m = machine(mod, k={2: 0xA5}, zmm={1: pack(old, 32) | (0xFF << 256)},
                            mem={0: (16, pack(src, 32))})
                m.step(dec(mod, [0x62, 0xF2, 0x7D, 0x2A, 0x89, 0x08]))
                exp = [src[0], old[1], src[1], old[3], old[4], src[2], old[6], src[3]]
                self.assertEqual(m.zmm[1], pack(exp, 32))
                self.assertEqual(m.xmm[1], pack(exp, 32) & ((1 << 128) - 1))
                # zeroing vpexpandq zmm1{k2}{z}, [rax+64]; mask 0x35
                src64 = [0x2222000000000000 + i for i in range(4)]
                m = machine(mod, k={2: 0x35}, zmm={1: pack([0xB000000000000000 + i for i in range(8)], 64)},
                            mem={64: (32, pack(src64, 64))})
                m.step(dec(mod, [0x62, 0xF2, 0xFD, 0xCA, 0x89, 0x48, 0x08]))
                exp = [src64[0], 0, src64[1], 0, src64[2], src64[3], 0, 0]
                self.assertEqual(m.zmm[1], pack(exp, 64))
                # vpcompressd [rax]{k7}, zmm1; mask 0x8001, tail unchanged
                vals = [0x33330000 + i for i in range(16)]
                m = machine(mod, k={7: 0x8001}, zmm={1: pack(vals, 32)},
                            mem={0: (16, pack([0xDEAD0000 + i for i in range(4)], 32))})
                m.step(dec(mod, [0x62, 0xF2, 0x7D, 0x4F, 0x8B, 0x08]))
                self.assertEqual(m.memory.read(0, 16),
                    pack([vals[0], vals[15], 0xDEAD0002, 0xDEAD0003], 32))
                # vpcompressq [rax+32]{k2}, ymm1; mask 0 writes nothing
                m = machine(mod, k={2: 0}, zmm={1: pack(src64, 64)},
                            mem={32: (8, 0xDEAD000000000000)})
                m.step(dec(mod, [0x62, 0xF2, 0xFD, 0x2A, 0x8B, 0x48, 0x04]))
                self.assertEqual(m.memory.read(32, 8), 0xDEAD000000000000)

if __name__ == "__main__":
    unittest.main()
