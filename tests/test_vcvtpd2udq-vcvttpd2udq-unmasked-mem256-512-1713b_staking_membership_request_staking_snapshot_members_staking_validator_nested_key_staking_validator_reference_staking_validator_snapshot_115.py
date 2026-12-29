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

def packd(vals):
    return sum(struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i) for i, v in enumerate(vals))

class UnmaskedVcvtpd2udq256512Mem(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                r = dec(mod, [0x62, 0xF1, 0xFC, 0x28, 0x79, 0x08])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vcvtpd2udq", ("x", 1), ("m", 0, None, 1, 0, False), 32, 16, 6))
                r = dec(mod, [0x62, 0xF1, 0xFC, 0x38, 0x79, 0x48, 0x01])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vcvtpd2udq", ("x", 1), ("m", 0, None, 1, 8, False), 32, 144, 7))
                r = dec(mod, [0x62, 0xF1, 0xFC, 0x48, 0x79, 0x48, 0x01])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vcvtpd2udq", ("x", 1), ("m", 0, None, 1, 64, False), 64, 32, 7))
                r = dec(mod, [0x62, 0xF1, 0xFC, 0x58, 0x79, 0x48, 0x02])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vcvtpd2udq", ("x", 1), ("m", 0, None, 1, 16, False), 64, 160, 7))
                r = dec(mod, [0x62, 0x31, 0xFC, 0x38, 0x78, 0x4C, 0x81, 0x01])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vcvttpd2udq", ("x", 9), ("m", 1, 8, 4, 8, False), 32, 208, 8))
                r = dec(mod, [0x62, 0x71, 0xFC, 0x48, 0x78, 0x78, 0xFF])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vcvttpd2udq", ("x", 15), ("m", 0, None, 1, -64, False), 64, 96, 7))
                base = [0x62, 0xF1, 0xFC, 0x28, 0x79, 0x08]
                bad = []
                for idx, val in [(1, 0xE1), (1, 0xF2), (2, 0x7C), (2, 0xFD), (2, 0xFE),
                                 (2, 0xF4), (2, 0xF8), (3, 0x29), (3, 0xA8), (3, 0x08),
                                 (3, 0x68), (3, 0x20), (4, 0x7A), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vcvtpd2udq xmm1, [rax]; ties-to-even, bits above 127 zeroed
                src = [0.5, 1.5, 2.5, -1.5]
                old = [0xA0000000 + i for i in range(4)]
                m = machine(mod, zmm={1: pack32(old) | (0xFF << 128)},
                            mem={0: (32, packd(src))})
                m.step(dec(mod, [0x62, 0xF1, 0xFC, 0x28, 0x79, 0x08]))
                exp = [0, 2, 2, 0xFFFFFFFF]
                self.assertEqual(m.zmm[1], pack32(exp))
                self.assertEqual(m.xmm[1], pack32(exp))
                # vcvtpd2udq xmm1, qword [rax+8]{1to4}; m64 broadcast, disp8 scaled by 8
                m = machine(mod, zmm={1: pack32(old) | (0xFF << 128)},
                            mem={8: (8, packd([2.5]))})
                m.step(dec(mod, [0x62, 0xF1, 0xFC, 0x38, 0x79, 0x48, 0x01]))
                self.assertEqual(m.zmm[1], pack32([2, 2, 2, 2]))
                # vcvtpd2udq ymm1, [rax+64]; NaN/inf/overflow, bits above 255 zeroed
                src8 = [1.5, -0.4, -0.5, float("nan"), float("inf"), -0.9, 3.7, 4294967295.5]
                m = machine(mod, zmm={1: pack32([0xB0000000 + i for i in range(8)]) | (0xFF << 256)},
                            mem={64: (64, packd(src8))})
                m.step(dec(mod, [0x62, 0xF1, 0xFC, 0x48, 0x79, 0x48, 0x01]))
                exp = [2, 0, 0, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 4, 0xFFFFFFFF]
                self.assertEqual(m.zmm[1], pack32(exp))
                self.assertEqual(m.xmm[1], pack32(exp) & ((1 << 128) - 1))
                # vcvttpd2udq ymm1, qword [rax+16]{1to8}; truncating broadcast -0.9 to 0
                m = machine(mod, zmm={1: pack32([0xB0000000 + i for i in range(8)]) | (0xFF << 256)},
                            mem={16: (8, packd([-0.9]))})
                m.step(dec(mod, [0x62, 0xF1, 0xFC, 0x58, 0x78, 0x48, 0x02]))
                self.assertEqual(m.zmm[1], 0)
                # vcvttpd2udq xmm9, qword [rcx+r8*4+8]{1to4}; SIB broadcast truncating
                m = machine(mod, regs={1: 0, 8: 0},
                            zmm={9: pack32(old) | (0xFF << 128)}, mem={8: (8, packd([4294967295.0]))})
                m.step(dec(mod, [0x62, 0x31, 0xFC, 0x38, 0x78, 0x4C, 0x81, 0x01]))
                self.assertEqual(m.zmm[9], pack32([0xFFFFFFFF] * 4))

if __name__ == "__main__":
    unittest.main()
