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

class UnmaskedExpandCompressBlendm256512Reg(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                r = dec(mod, [0x62, 0xF2, 0x7D, 0x28, 0x88, 0xCA])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vexpandps", ("x", 1), ("x", 2), 32, 32, 6))
                r = dec(mod, [0x62, 0xF2, 0xFD, 0x48, 0x88, 0xCA])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vexpandpd", ("x", 1), ("x", 2), 64, 80, 6))
                r = dec(mod, [0x62, 0xF2, 0xFD, 0x48, 0x8A, 0xD1])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vcompresspd", ("x", 1), ("x", 2), 64, 208, 6))
                r = dec(mod, [0x62, 0xF2, 0x7D, 0x48, 0x8A, 0xD1])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc), ("vcompressps", ("x", 1), ("x", 2), 64, 192))
                r = dec(mod, [0x62, 0xF2, 0x65, 0x28, 0x65, 0xCA])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vblendmps", ("x", 1), ("x", 2), 32, 291, 6))
                r = dec(mod, [0x62, 0xF2, 0xE5, 0x48, 0x65, 0xCA])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vblendmpd", ("x", 1), ("x", 2), 64, 339, 6))
                base = [0x62, 0xF2, 0x7D, 0x28, 0x88, 0xCA]
                bad = []
                for idx, val in [(1, 0xE2), (1, 0xF3), (2, 0x7C), (2, 0x75), (2, 0x79),
                                 (3, 0x2A), (3, 0xA8), (3, 0x08), (3, 0x68), (3, 0x38),
                                 (3, 0x20), (4, 0x89), (5, 0x08)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vexpandps ymm1, ymm2 unmasked: identity, bits above 255 zeroed
                src = [0x11110000 + i for i in range(8)]
                old = [0xA0000000 + i for i in range(16)]
                m = machine(mod, zmm={1: pack(old, 32), 2: pack(src + old[8:], 32)})
                m.step(dec(mod, [0x62, 0xF2, 0x7D, 0x28, 0x88, 0xCA]))
                self.assertEqual(m.zmm[1], pack(src, 32))
                self.assertEqual(m.xmm[1], pack(src, 32) & ((1 << 128) - 1))
                # vcompresspd zmm1, zmm2 unmasked: identity over 512 bits
                src64 = [0x2222000000000000 + i for i in range(8)]
                m = machine(mod, zmm={1: pack([0xB000000000000000 + i for i in range(8)], 64), 2: pack(src64, 64)})
                m.step(dec(mod, [0x62, 0xF2, 0xFD, 0x48, 0x8A, 0xD1]))
                self.assertEqual(m.zmm[1], pack(src64, 64))
                # vblendmps ymm1, ymm3, ymm2 unmasked: src2 selected, src1 ignored
                m = machine(mod, zmm={1: pack(old, 32), 2: pack(src, 32), 3: pack(old, 32)})
                m.step(dec(mod, [0x62, 0xF2, 0x65, 0x28, 0x65, 0xCA]))
                self.assertEqual(m.zmm[1], pack(src, 32))
                # vblendmpd zmm1, zmm3, zmm2 unmasked: src2 selected
                m = machine(mod, zmm={1: pack(old[:8], 64), 2: pack(src64, 64), 3: pack(old[:8], 64)})
                m.step(dec(mod, [0x62, 0xF2, 0xE5, 0x48, 0x65, 0xCA]))
                self.assertEqual(m.zmm[1], pack(src64, 64))
                # aliasing vexpandps ymm1, ymm1: low 256 kept, upper zeroed
                m = machine(mod, zmm={1: pack(src + old[8:], 32)})
                m.step(dec(mod, [0x62, 0xF2, 0x7D, 0x28, 0x88, 0xC9]))
                self.assertEqual(m.zmm[1], pack(src, 32))
                # aliasing vcompressps ymm1, ymm1 likewise
                m = machine(mod, zmm={1: pack(src + old[8:], 32)})
                m.step(dec(mod, [0x62, 0xF2, 0x7D, 0x28, 0x8A, 0xC9]))
                self.assertEqual(m.zmm[1], pack(src, 32))

if __name__ == "__main__":
    unittest.main()
