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

def pack32(vals):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(vals))

def packf(vals):
    return pack32([struct.unpack("<I", struct.pack("<f", v))[0] for v in vals])

class UnmaskedVcvtps2udq256512Mem(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                r = dec(mod, [0x62, 0xF1, 0x7C, 0x28, 0x79, 0x08])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vcvtps2udq", ("x", 1), ("m", 0, None, 1, 0, False), 32, 16, 6))
                r = dec(mod, [0x62, 0xF1, 0x7C, 0x28, 0x79, 0x48, 0x01])
                self.assertEqual((r.b, r.cc, r.size), (("m", 0, None, 1, 32, False), 16, 7))
                r = dec(mod, [0x62, 0xF1, 0x7C, 0x48, 0x79, 0x48, 0x01])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vcvtps2udq", ("x", 1), ("m", 0, None, 1, 64, False), 64, 32, 7))
                r = dec(mod, [0x62, 0xF1, 0x7C, 0x38, 0x79, 0x08])
                self.assertEqual((r.b, r.width, r.cc, r.size),
                    (("m", 0, None, 1, 0, False), 32, 144, 6))
                r = dec(mod, [0x62, 0xF1, 0x7C, 0x58, 0x79, 0x48, 0x01])
                self.assertEqual((r.b, r.width, r.cc, r.size),
                    (("m", 0, None, 1, 4, False), 64, 160, 7))
                r = dec(mod, [0x62, 0x31, 0x7C, 0x28, 0x78, 0x4C, 0x81, 0x01])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vcvttps2udq", ("x", 9), ("m", 1, 8, 4, 32, False), 32, 80, 8))
                r = dec(mod, [0x62, 0x71, 0x7C, 0x48, 0x78, 0x38])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vcvttps2udq", ("x", 15), ("m", 0, None, 1, 0, False), 64, 96, 6))
                base = [0x62, 0xF1, 0x7C, 0x28, 0x79, 0x08]
                bad = []
                for idx, val in [(1, 0xE1), (1, 0xF2), (2, 0x7D), (2, 0x7B), (2, 0xFC),
                                 (3, 0x2A), (3, 0xA8), (3, 0x08), (3, 0x68), (3, 0x20),
                                 (4, 0x7A), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vcvtps2udq ymm1, [rax]; all lanes, upper zeroed
                src = [0.5, 1.5, 2.5, 3.7, -0.4, -1.0, float("nan"), 2147483648.0]
                m = machine(mod, zmm={1: pack32([0xA0000000 + i for i in range(8)]) | (0xFF << 256)},
                            mem={0: (32, packf(src))})
                m.step(dec(mod, [0x62, 0xF1, 0x7C, 0x28, 0x79, 0x08]))
                exp = [0, 2, 2, 4, 0, 0xFFFFFFFF, 0xFFFFFFFF, 0x80000000]
                self.assertEqual(m.zmm[1], pack32(exp))
                self.assertEqual(m.xmm[1], pack32(exp) & ((1 << 128) - 1))
                # vcvtps2udq zmm1, [rax+64]
                src16 = [1.5] + [9.0] * 14 + [4294967296.0]
                m = machine(mod, zmm={1: pack32([0xB0000000 + i for i in range(16)])},
                            mem={64: (64, packf(src16))})
                m.step(dec(mod, [0x62, 0xF1, 0x7C, 0x48, 0x79, 0x48, 0x01]))
                self.assertEqual(m.zmm[1], pack32([2] + [9] * 14 + [0xFFFFFFFF]))
                # vcvttps2udq ymm9, [rcx+r8*4+32]; truncating
                src = [0.9, 1.9, 2.1, -0.9, -1.0, float("inf"), 4294967040.0, 3.0]
                m = machine(mod, regs={1: 0, 8: 0}, mem={32: (32, packf(src))})
                m.step(dec(mod, [0x62, 0x31, 0x7C, 0x28, 0x78, 0x4C, 0x81, 0x01]))
                exp = [0, 1, 2, 0, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFF00, 3]
                self.assertEqual(m.zmm[9], pack32(exp))
                # broadcast vcvtps2udq zmm1, dword [rax+4]{1to16}
                m = machine(mod, mem={4: (4, packf([1.5]))})
                m.step(dec(mod, [0x62, 0xF1, 0x7C, 0x58, 0x79, 0x48, 0x01]))
                self.assertEqual(m.zmm[1], pack32([2] * 16))
                # broadcast vcvtps2udq ymm1, dword [rax]{1to8}
                m = machine(mod, mem={0: (4, packf([2.5]))})
                m.step(dec(mod, [0x62, 0xF1, 0x7C, 0x38, 0x79, 0x08]))
                self.assertEqual(m.zmm[1], pack32([2] * 8))

if __name__ == "__main__":
    unittest.main()
