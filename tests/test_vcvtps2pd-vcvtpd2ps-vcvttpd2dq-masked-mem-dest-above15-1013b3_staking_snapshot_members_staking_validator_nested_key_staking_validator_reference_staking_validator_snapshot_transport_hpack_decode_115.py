import math, struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
MODULES = [staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115]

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

PS = [1.5, -2.25, 0.1, 1e30, -0.0, 3.4028235e38, 1e-45, -123456.75]
PS = [struct.unpack("<f", struct.pack("<f", x))[0] for x in PS]
PD = [1.5, -2.25, 0.1, 1e300, -0.0, 2147483647.9, -2147483648.9, 1e30]
OLDPD = [100.0 + i for i in range(8)]
OLDPS = [200.0 + i for i in range(16)]
OLDDQ = [1000 + i for i in range(16)]
def pack32(vals): return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(vals))
def pack64(vals): return sum((v & 0xFFFFFFFFFFFFFFFF) << (64 * i) for i, v in enumerate(vals))
def f32(x): return struct.unpack("<I", struct.pack("<f", x))[0]
def f64(x): return struct.unpack("<Q", struct.pack("<d", x))[0]
MEMPS = pack32([f32(x) for x in PS])
MEMPD = pack64([f64(x) for x in PD])
def model(kind, mask, ll, zero):
    lanes = 2 << ll; out = 0
    for i in range(lanes):
        if kind == 0:
            v = f64(PS[i]) if mask >> i & 1 else (0 if zero else f64(OLDPD[i]))
            out |= v << (64 * i)
        elif kind == 1:
            if mask >> i & 1:
                try: v = f32(PD[i])
                except OverflowError: v = 0xFF800000 if PD[i] < 0 else 0x7F800000
            elif zero: v = 0
            else: v = f32(OLDPS[i])
            out |= v << (32 * i)
        else:
            if mask >> i & 1:
                t = math.trunc(PD[i]); v = t & 0xFFFFFFFF if -2147483648 <= t < 2147483648 else 0x80000000
            elif zero: v = 0
            else: v = OLDDQ[i] & 0xFFFFFFFF
            out |= v << (32 * i)
    return out

class MaskedMemDestAbove15Vcvtps2pdVcvtpd2psVcvttpd2dq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x7C, 0x0A, 0x5A, 0x48, 0x02], "vcvtps2pd", 17, ("m", 0, None, 1, 16, False), 16, 2, 7),
                    ([0x62, 0x21, 0xFD, 0xAB, 0x5A, 0x4C, 0x81, 0x02], "vcvtpd2ps", 25, ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16 | 64, 8),
                    ([0x62, 0x61, 0xFD, 0xCF, 0xE6, 0x38], "vcvttpd2dq", 31, ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32 | 128, 6),
                    ([0x62, 0xE1, 0x7C, 0x09, 0x5A, 0x00], "vcvtps2pd", 16, ("m", 0, None, 1, 0, False), 16, 1, 6),
                    ([0x62, 0xE1, 0xFD, 0x4A, 0x5A, 0x48, 0x01], "vcvtpd2ps", 17, ("m", 0, None, 1, 64, False), 64, 2 | 32 | 64, 7),
                    ([0x62, 0xE1, 0xFD, 0x4A, 0xE6, 0x48, 0x01], "vcvttpd2dq", 17, ("m", 0, None, 1, 64, False), 64, 2 | 32 | 128, 7),
                    ([0x62, 0xE1, 0x7C, 0x4A, 0x5A, 0x48, 0x01], "vcvtps2pd", 17, ("m", 0, None, 1, 32, False), 64, 2 | 32, 7),
                    ([0x62, 0xE1, 0xFD, 0x09, 0x5A, 0x00], "vcvtpd2ps", 16, ("m", 0, None, 1, 0, False), 16, 1 | 64, 6),
                    ([0x62, 0xE1, 0xFD, 0x09, 0xE6, 0x40, 0x01], "vcvttpd2dq", 16, ("m", 0, None, 1, 16, False), 16, 1 | 128, 7),
                    ([0x62, 0xE1, 0x7C, 0x2A, 0x5A, 0x48, 0x01], "vcvtps2pd", 17, ("m", 0, None, 1, 16, False), 32, 2 | 16, 7),
                    ([0x62, 0xE1, 0xFD, 0x0A, 0x5A, 0x48, 0x02], "vcvtpd2ps", 17, ("m", 0, None, 1, 32, False), 16, 2 | 64, 7),
                    ([0x62, 0x21, 0xFD, 0xAB, 0xE6, 0x4C, 0x81, 0x02], "vcvttpd2dq", 25, ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16 | 128, 8),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0x7C, 0x0A, 0x5A, 0x48, 0x02]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0),
                                 (2, 0x7D), (2, 0xFC), (2, 0x74), (2, 0xFD - 0x80),
                                 (3, 0x02), (3, 0x00), (3, 0x1A), (3, 0x6A),
                                 (4, 0x5B), (4, 0xE7), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                bad.append([0x62, 0xE1, 0x7C, 0x0A, 0xE6, 0x48, 0x02])
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vcvtps2pd xmm17{k2=0b10}, [rax+16] merging, upper zeroed
                m = machine(mod, zmm={17: pack64([f64(x) for x in OLDPD[:2]]) | (0xFF << 200)},
                            k={2: 0x2}, mem={16: (8, MEMPS & ((1 << 64) - 1))})
                m.step(dec(mod, [0x62, 0xE1, 0x7C, 0x0A, 0x5A, 0x48, 0x02]))
                self.assertEqual(m.zmm[17], model(0, 0x2, 0, False))
                self.assertEqual(m.xmm[17], model(0, 0x2, 0, False))
                # vcvtpd2ps xmm25{k3=0x5}{z}, SIB [rcx+r8*4+64] zeroing
                m = machine(mod, zmm={25: pack32([f32(x) for x in OLDPS])},
                            k={3: 0x5}, regs={1: 0, 8: 0}, mem={64: (32, MEMPD & ((1 << 256) - 1))})
                m.step(dec(mod, [0x62, 0x21, 0xFD, 0xAB, 0x5A, 0x4C, 0x81, 0x02]))
                self.assertEqual(m.zmm[25], model(1, 0x5, 1, True))
                # vcvttpd2dq ymm31{k7=0xA5}{z}, [rax] zeroing
                m = machine(mod, zmm={31: pack32(OLDDQ)}, k={7: 0xA5}, mem={0: (64, MEMPD)})
                m.step(dec(mod, [0x62, 0x61, 0xFD, 0xCF, 0xE6, 0x38]))
                self.assertEqual(m.zmm[31], model(2, 0xA5, 2, True))
                # vcvtps2pd zmm17{k2=0xA5}, [rax+32] merging
                m = machine(mod, zmm={17: pack64([f64(x) for x in OLDPD])},
                            k={2: 0xA5}, mem={32: (32, MEMPS)})
                m.step(dec(mod, [0x62, 0xE1, 0x7C, 0x4A, 0x5A, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(0, 0xA5, 2, False))
                # vcvtpd2ps ymm17{k2=0xA5}, [rax+64] merging incl overflow to inf
                m = machine(mod, zmm={17: pack32([f32(x) for x in OLDPS])},
                            k={2: 0xA5}, mem={64: (64, MEMPD)})
                m.step(dec(mod, [0x62, 0xE1, 0xFD, 0x4A, 0x5A, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(1, 0xA5, 2, False))
                # vcvttpd2dq ymm17{k2=0xA5}, [rax+64] merging incl indefinite
                m = machine(mod, zmm={17: pack32(OLDDQ)}, k={2: 0xA5}, mem={64: (64, MEMPD)})
                m.step(dec(mod, [0x62, 0xE1, 0xFD, 0x4A, 0xE6, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(2, 0xA5, 2, False))
                # vcvtps2pd ymm17{k2=0x5}, [rax+16] merging
                m = machine(mod, zmm={17: pack64([f64(x) for x in OLDPD])},
                            k={2: 0x5}, mem={16: (16, MEMPS & ((1 << 128) - 1))})
                m.step(dec(mod, [0x62, 0xE1, 0x7C, 0x2A, 0x5A, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(0, 0x5, 1, False))
                # vcvtpd2ps xmm16{k1=0x2}, [rax] merging, upper zeroed
                m = machine(mod, zmm={16: pack32([f32(x) for x in OLDPS]) | (0xFF << 200)},
                            k={1: 0x2}, mem={0: (16, MEMPD & ((1 << 128) - 1))})
                m.step(dec(mod, [0x62, 0xE1, 0xFD, 0x09, 0x5A, 0x00]))
                self.assertEqual(m.zmm[16], model(1, 0x2, 0, False))
                # vcvttpd2dq xmm16{k1=0x2}, [rax+16] merging
                m = machine(mod, zmm={16: pack32(OLDDQ)}, k={1: 0x2},
                            mem={16: (16, MEMPD & ((1 << 128) - 1))})
                m.step(dec(mod, [0x62, 0xE1, 0xFD, 0x09, 0xE6, 0x40, 0x01]))
                self.assertEqual(m.zmm[16], model(2, 0x2, 0, False))
if __name__ == "__main__":
    unittest.main()
