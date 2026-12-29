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

def machine(mod, zmm=None, mem=None, regs=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 16; m.k = [0] * 8; m.zmm = [0] * 16
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (regs or {}).items(): m.regs[i] = v
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for addr, (count, value) in (mem or {}).items(): m.memory.write(addr, count, value)
    return m

def pack(elems, bits):
    return sum(e << (bits * i) for i, e in enumerate(elems))

class UnmaskedIntExpandCompress256512Mem(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                r = dec(mod, [0x62, 0xF2, 0x7D, 0x28, 0x89, 0x08])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vpexpandd", ("x", 1), ("m", 0, None, 1, 0, False), 32, 32, 6))
                r = dec(mod, [0x62, 0xF2, 0xFD, 0x48, 0x89, 0x48, 0x08])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vpexpandq", ("x", 1), ("m", 0, None, 1, 64, False), 64, 80, 7))
                r = dec(mod, [0x62, 0xF2, 0x7D, 0x28, 0x8B, 0x08])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vpcompressd", ("m", 0, None, 1, 0, False), ("x", 1), 32, 160, 6))
                r = dec(mod, [0x62, 0xF2, 0xFD, 0x48, 0x8B, 0x48, 0x04])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vpcompressq", ("m", 0, None, 1, 32, False), ("x", 1), 64, 208, 7))
                r = dec(mod, [0x62, 0xB2, 0x7D, 0x28, 0x89, 0x4C, 0x81, 0x04])
                self.assertEqual((r.op, r.a, r.b, r.size),
                    ("vpexpandd", ("x", 1), ("m", 1, 8, 4, 16, False), 8))
                base = [0x62, 0xF2, 0x7D, 0x28, 0x89, 0x08]
                bad = []
                for idx, val in [(1, 0xE2), (1, 0xF3), (2, 0x7C), (2, 0x75), (2, 0x79),
                                 (3, 0x2A), (3, 0xA8), (3, 0x08), (3, 0x68), (3, 0x38),
                                 (3, 0x20), (4, 0x8D), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                src = [0x11110000 + i for i in range(8)]
                old = [0xA0000000 + i for i in range(16)]
                # vpexpandd ymm1, [rax] unmasked: full load, bits above 255 zeroed
                m = machine(mod, zmm={1: pack(old, 32)}, mem={0: (32, pack(src, 32))})
                m.step(dec(mod, [0x62, 0xF2, 0x7D, 0x28, 0x89, 0x08]))
                self.assertEqual(m.zmm[1], pack(src, 32))
                self.assertEqual(m.xmm[1], pack(src, 32) & ((1 << 128) - 1))
                # vpexpandq zmm1, [rax+64] unmasked
                src64 = [0x2222000000000000 + i for i in range(8)]
                m = machine(mod, zmm={1: pack(old[:8], 64)}, mem={64: (64, pack(src64, 64))})
                m.step(dec(mod, [0x62, 0xF2, 0xFD, 0x48, 0x89, 0x48, 0x08]))
                self.assertEqual(m.zmm[1], pack(src64, 64))
                # vpcompressd [rax], ymm1 unmasked: full store, tail unchanged
                m = machine(mod, zmm={1: pack(src + old[8:], 32)},
                            mem={0: (40, pack([0xDEAD0000 + i for i in range(10)], 32))})
                m.step(dec(mod, [0x62, 0xF2, 0x7D, 0x28, 0x8B, 0x08]))
                self.assertEqual(m.memory.read(0, 40),
                    pack(src + [0xDEAD0008, 0xDEAD0009], 32))
                # vpcompressq [rax+32], zmm1 unmasked
                m = machine(mod, zmm={1: pack(src64, 64)})
                m.step(dec(mod, [0x62, 0xF2, 0xFD, 0x48, 0x8B, 0x48, 0x04]))
                self.assertEqual(m.memory.read(32, 64), pack(src64, 64))
                # SIB vpexpandd ymm1, [rcx+r8*4+16]
                m = machine(mod, regs={1: 0, 8: 4}, mem={32: (32, pack(src, 32))})
                m.step(dec(mod, [0x62, 0xB2, 0x7D, 0x28, 0x89, 0x4C, 0x81, 0x04]))
                self.assertEqual(m.zmm[1], pack(src, 32))

if __name__ == "__main__":
    unittest.main()
