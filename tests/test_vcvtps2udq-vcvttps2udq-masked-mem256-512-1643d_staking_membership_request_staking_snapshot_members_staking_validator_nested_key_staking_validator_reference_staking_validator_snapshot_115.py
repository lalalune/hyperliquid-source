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

def machine(mod, k=None, zmm=None, mem=None, regs=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 16; m.k = [0] * 8; m.zmm = [0] * 16
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (regs or {}).items(): m.regs[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for addr, (count, value) in (mem or {}).items(): m.memory.write(addr, count, value)
    return m

def pack32(vals):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(vals))

def packf(vals):
    return pack32([struct.unpack("<I", struct.pack("<f", v))[0] for v in vals])

class MaskedVcvtps2udq256512Mem(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                r = dec(mod, [0x62, 0xF1, 0x7C, 0x2A, 0x79, 0x08])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vcvtps2udq", ("x", 1), ("m", 0, None, 1, 0, False), 32, 18, 6))
                r = dec(mod, [0x62, 0xF1, 0x7C, 0x2A, 0x79, 0x48, 0x01])
                self.assertEqual((r.b, r.cc, r.size), (("m", 0, None, 1, 32, False), 18, 7))
                r = dec(mod, [0x62, 0xF1, 0x7C, 0xCA, 0x79, 0x48, 0x01])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vcvtps2udq", ("x", 1), ("m", 0, None, 1, 64, False), 64, 42, 7))
                r = dec(mod, [0x62, 0xF1, 0x7C, 0x3A, 0x79, 0x08])
                self.assertEqual((r.b, r.cc, r.size), (("m", 0, None, 1, 0, False), 146, 6))
                r = dec(mod, [0x62, 0xF1, 0x7C, 0x5A, 0x79, 0x48, 0x01])
                self.assertEqual((r.b, r.width, r.cc, r.size),
                    (("m", 0, None, 1, 4, False), 64, 162, 7))
                r = dec(mod, [0x62, 0x31, 0x7C, 0x2B, 0x78, 0x4C, 0x81, 0x01])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vcvttps2udq", ("x", 9), ("m", 1, 8, 4, 32, False), 32, 83, 8))
                r = dec(mod, [0x62, 0x71, 0x7C, 0xCF, 0x78, 0x38])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vcvttps2udq", ("x", 15), ("m", 0, None, 1, 0, False), 64, 111, 6))
                base = [0x62, 0xF1, 0x7C, 0x2A, 0x79, 0x08]
                bad = []
                for idx, val in [(1, 0xE1), (1, 0xF2), (2, 0x7D), (2, 0x7B), (2, 0xFC),
                                 (3, 0x28), (3, 0x0A), (3, 0x6A), (3, 0x22),
                                 (4, 0x7A), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vcvtps2udq ymm1{k2}, [rax]; mask A5 merging, upper zeroed
                src = [0.5, 1.5, 2.5, 3.7, -0.4, -1.0, float("nan"), 2147483648.0]
                old = [0xA0000000 + i for i in range(8)]
                m = machine(mod, k={2: 0xA5}, zmm={1: pack32(old) | (0xFF << 256)},
                            mem={0: (32, packf(src))})
                m.step(dec(mod, [0x62, 0xF1, 0x7C, 0x2A, 0x79, 0x08]))
                exp = [0, old[1], 2, old[3], old[4], 0xFFFFFFFF, old[6], 0x80000000]
                self.assertEqual(m.zmm[1], pack32(exp))
                self.assertEqual(m.xmm[1], pack32(exp) & ((1 << 128) - 1))
                # zeroing vcvtps2udq zmm1{k2}{z}, [rax+64]; mask 0x8001
                src16 = [1.5] + [9.0] * 14 + [4294967296.0]
                m = machine(mod, k={2: 0x8001},
                            zmm={1: pack32([0xB0000000 + i for i in range(16)])},
                            mem={64: (64, packf(src16))})
                m.step(dec(mod, [0x62, 0xF1, 0x7C, 0xCA, 0x79, 0x48, 0x01]))
                self.assertEqual(m.zmm[1], pack32([2] + [0] * 14 + [0xFFFFFFFF]))
                # vcvttps2udq ymm9{k3}, [rcx+r8*4+32]; mask FF truncating
                src = [0.9, 1.9, 2.1, -0.9, -1.0, float("inf"), 4294967040.0, 3.0]
                m = machine(mod, k={3: 0xFF}, regs={1: 0, 8: 0},
                            zmm={9: pack32(old)}, mem={32: (32, packf(src))})
                m.step(dec(mod, [0x62, 0x31, 0x7C, 0x2B, 0x78, 0x4C, 0x81, 0x01]))
                exp = [0, 1, 2, 0, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFF00, 3]
                self.assertEqual(m.zmm[9], pack32(exp))
                # broadcast vcvtps2udq zmm1{k2}, dword [rax+4]{1to16}; mask 8001 merging
                old16 = [0xC0000000 + i for i in range(16)]
                m = machine(mod, k={2: 0x8001}, zmm={1: pack32(old16)},
                            mem={4: (4, packf([1.5]))})
                m.step(dec(mod, [0x62, 0xF1, 0x7C, 0x5A, 0x79, 0x48, 0x01]))
                exp = [2] + old16[1:15] + [2]
                self.assertEqual(m.zmm[1], pack32(exp))

if __name__ == "__main__":
    unittest.main()
