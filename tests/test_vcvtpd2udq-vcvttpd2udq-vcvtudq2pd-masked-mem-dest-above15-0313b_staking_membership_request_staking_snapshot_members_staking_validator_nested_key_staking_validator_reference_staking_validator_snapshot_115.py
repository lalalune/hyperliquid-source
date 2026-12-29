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
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, zmm=None, k=None, mem=None, regs=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8; m.zmm = [0] * 32
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (regs or {}).items(): m.regs[i] = v
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    for addr, (count, value) in (mem or {}).items(): m.memory.write(addr, count, value)
    return m

def packd(vals): return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(vals))
def packq(vals): return sum((v & 0xFFFFFFFFFFFFFFFF) << (64 * i) for i, v in enumerate(vals))
def packf(vals): return packq([struct.unpack("<Q", struct.pack("<d", v))[0] for v in vals])
def dbits(v): return struct.unpack("<Q", struct.pack("<d", v))[0]

def cvt_model(f, trunc):
    if trunc:
        return int(f) if -1.0 < f < 4294967296.0 else 0xFFFFFFFF
    if f != f or f >= 4294967296.0 or f < -0.5:
        return 0xFFFFFFFF
    r = round(f)
    return r if r < 4294967296 else 0xFFFFFFFF

DOUBLES = [1.5, 2.5, -1.0, float("nan"), 4294967295.0, 4294967296.0, -0.4, -0.6]

class MaskedMemDestAbove15Vcvtpd2udqVcvttpd2udqVcvtudq2pd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0xFC, 0x2A, 0x79, 0x48, 0x02], "vcvtpd2udq", 17, ("m", 0, None, 1, 64, False), 16, 18, 7),
                    ([0x62, 0x21, 0xFC, 0xCB, 0x78, 0x4C, 0x81, 0x01], "vcvttpd2udq", 25, ("m", 1, 8, 4, 64, False), 32, 107, 8),
                    ([0x62, 0xE1, 0x7E, 0x2A, 0x7A, 0x48, 0x01], "vcvtudq2pd", 17, ("m", 0, None, 1, 16, False), 32, 146, 7),
                    ([0x62, 0x21, 0x7E, 0xCB, 0x7A, 0x4C, 0x81, 0x01], "vcvtudq2pd", 25, ("m", 1, 8, 4, 32, False), 64, 171, 8),
                    ([0x62, 0xE1, 0xFC, 0x4A, 0x79, 0x48, 0x01], "vcvtpd2udq", 17, ("m", 0, None, 1, 64, False), 32, 34, 7),
                    ([0x62, 0x61, 0xFC, 0xAF, 0x78, 0x38], "vcvttpd2udq", 31, ("m", 0, None, 1, 0, False), 16, 95, 6),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0xFC, 0x2A, 0x79, 0x48, 0x02]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE3), (1, 0xE0),
                                 (2, 0xFD), (2, 0x7C), (2, 0x7E), (2, 0xF4), (2, 0xFA),
                                 (3, 0x3A), (3, 0x22), (3, 0x28), (3, 0x0A), (3, 0x6A),
                                 (4, 0x7B), (4, 0x7A), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x62, 0xE1, 0xFC, 0x2A, 0x7A, 0x48, 0x01])
                bad.append([0x62, 0xE1, 0x7E, 0x2A, 0x79, 0x48, 0x02])
                bad.append([0x62, 0xE1, 0x7E, 0x0A, 0x7A, 0x48, 0x01])
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vcvtpd2udq xmm17{k2=5}, [rax+64] merging, nearest-even, indefinite
                dest = [100, 101, 102, 103]
                m = machine(mod, zmm={17: packd(dest) | (0xFF << 200)}, k={2: 5}, mem={64: (32, packf(DOUBLES[:4]))})
                m.step(dec(mod, [0x62, 0xE1, 0xFC, 0x2A, 0x79, 0x48, 0x02]))
                want = [cvt_model(DOUBLES[i], False) if (5 >> i) & 1 else dest[i] for i in range(4)]
                self.assertEqual(m.zmm[17], packd(want))
                self.assertEqual(m.xmm[17], packd(want))
                # vcvttpd2udq ymm25{k3=0x5A}{z}, [rcx+r8*4+64] zeroing, truncation
                m = machine(mod, zmm={25: packd([1] * 8)}, k={3: 0x5A}, regs={1: 0, 8: 0}, mem={64: (64, packf(DOUBLES))})
                m.step(dec(mod, [0x62, 0x21, 0xFC, 0xCB, 0x78, 0x4C, 0x81, 0x01]))
                want = [cvt_model(DOUBLES[i], True) if (0x5A >> i) & 1 else 0 for i in range(8)]
                self.assertEqual(m.zmm[25], packd(want))
                # vcvtudq2pd ymm17{k2=5}, [rax+16] merging per qword, upper zeroed
                u = [0, 4294967295, 42, 7]
                m = machine(mod, zmm={17: packf([1.5, 2.5, 3.5, 4.5]) | (0xFF << 300)}, k={2: 5}, mem={16: (16, packd(u))})
                m.step(dec(mod, [0x62, 0xE1, 0x7E, 0x2A, 0x7A, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], packq([dbits(0.0), dbits(2.5), dbits(42.0), dbits(4.5)]))
                # vcvtudq2pd zmm25{k3=0x81}{z} via SIB encoding k3, mask value 0x81, zeroing
                u = [i * 123456789 % (1 << 32) for i in range(8)]
                m = machine(mod, zmm={25: packq([1] * 8)}, k={3: 0x81}, regs={1: 0, 8: 0}, mem={32: (32, packd(u))})
                m.step(dec(mod, [0x62, 0x21, 0x7E, 0xCB, 0x7A, 0x4C, 0x81, 0x01]))
                want = [dbits(float(u[i])) if (0x81 >> i) & 1 else 0 for i in range(8)]
                self.assertEqual(m.zmm[25], packq(want))
                # vcvtpd2udq ymm17{k2=0x81}, [rax+64] merging
                dest = [2000 + i for i in range(8)]
                m = machine(mod, zmm={17: packd(dest)}, k={2: 0x81}, mem={64: (64, packf(DOUBLES))})
                m.step(dec(mod, [0x62, 0xE1, 0xFC, 0x4A, 0x79, 0x48, 0x01]))
                want = [cvt_model(DOUBLES[i], False) if (0x81 >> i) & 1 else dest[i] for i in range(8)]
                self.assertEqual(m.zmm[17], packd(want))
if __name__ == "__main__":
    unittest.main()
