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

class MaskedVcvtpd2udq128RegMem(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                r = dec(mod, [0x62, 0xF1, 0xFC, 0x0A, 0x79, 0xCA])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vcvtpd2udq", ("x", 1), ("x", 2), 16, 2, 6))
                r = dec(mod, [0x62, 0xF1, 0xFC, 0x8A, 0x79, 0x48, 0x01])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vcvtpd2udq", ("x", 1), ("m", 0, None, 1, 16, False), 16, 10, 7))
                r = dec(mod, [0x62, 0x31, 0xFC, 0x0F, 0x78, 0x4C, 0x81, 0x02])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vcvttpd2udq", ("x", 9), ("m", 1, 8, 4, 32, False), 16, 71, 8))
                r = dec(mod, [0x62, 0xF1, 0xFC, 0x1A, 0x79, 0x08])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vcvtpd2udq", ("x", 1), ("m", 0, None, 1, 0, False), 16, 18, 6))
                r = dec(mod, [0x62, 0xF1, 0xFC, 0x9A, 0x78, 0x48, 0x01])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vcvttpd2udq", ("x", 1), ("m", 0, None, 1, 8, False), 16, 90, 7))
                base = [0x62, 0xF1, 0xFC, 0x0A, 0x79, 0xCA]
                bad = []
                for idx, val in [(1, 0xE1), (1, 0xF2), (2, 0x7C), (2, 0xFD), (2, 0xFE),
                                 (2, 0xF4), (2, 0xF8), (3, 0x2A), (3, 0x4A), (3, 0x6A),
                                 (3, 0x08), (3, 0x02), (3, 0x1A), (4, 0x7A)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vcvtpd2udq xmm1{k2}, xmm2; mask 10 merging, bits above 63 zeroed
                old = [0xA0000000, 0xA0000001]
                m = machine(mod, k={2: 0x2},
                            zmm={1: pack32(old) | (0xFF << 64), 2: packd([0.5, 1.5])})
                m.step(dec(mod, [0x62, 0xF1, 0xFC, 0x0A, 0x79, 0xCA]))
                exp = [old[0], 2]
                self.assertEqual(m.zmm[1], pack32(exp))
                self.assertEqual(m.xmm[1], pack32(exp))
                # vcvtpd2udq xmm1{k2}{z}, [rax+16]; mask 01 zeroing, scaled disp8
                m = machine(mod, k={2: 0x1}, zmm={1: pack32(old) | (0xFF << 64)},
                            mem={16: (16, packd([-1.5, 4294967295.5]))})
                m.step(dec(mod, [0x62, 0xF1, 0xFC, 0x8A, 0x79, 0x48, 0x01]))
                exp = [0xFFFFFFFF, 0]
                self.assertEqual(m.zmm[1], pack32(exp))
                self.assertEqual(m.xmm[1], pack32(exp))
                # vcvtpd2udq xmm1{k2}, qword ptr [rax]{1to2}; broadcast, mask 11
                m = machine(mod, k={2: 0x3}, zmm={1: pack32(old) | (0xFF << 64)},
                            mem={0: (8, packd([2.5]))})
                m.step(dec(mod, [0x62, 0xF1, 0xFC, 0x1A, 0x79, 0x08]))
                exp = [2, 2]
                self.assertEqual(m.zmm[1], pack32(exp))
                self.assertEqual(m.xmm[1], pack32(exp))
                # vcvttpd2udq xmm9{k7}, [rcx+r8*4+32]; mask 11 truncating, SIB + scaled disp8
                m = machine(mod, k={7: 0x3}, regs={1: 0, 8: 0},
                            zmm={9: pack32(old) | (0xFF << 64)},
                            mem={32: (16, packd([1.9, -0.9]))})
                m.step(dec(mod, [0x62, 0x31, 0xFC, 0x0F, 0x78, 0x4C, 0x81, 0x02]))
                exp = [1, 0]
                self.assertEqual(m.zmm[9], pack32(exp))
                self.assertEqual(m.xmm[9], pack32(exp))

if __name__ == "__main__":
    unittest.main()
