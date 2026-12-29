import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
MODULES = [staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115]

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

def fbits(x): return struct.unpack("<I", struct.pack("<f", x))[0]
def packd(vals): return sum(struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i) for i, v in enumerate(vals))
def packw(vals): return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(vals))

OLD = [0x11111111, 0x22222222, 0x33333333, 0x44444444, 0x55555555, 0x66666666, 0x77777777, 0x88888888]

class MaskedMemDestAbove15Vcvtpd2psVcvttpd2dqVcvtpd2dq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0xFD, 0x0A, 0x5A, 0x48, 0x01], "vcvtpd2ps", 17, ("m", 0, None, 1, 16, False), 16, 2, 7),
                    ([0x62, 0x21, 0xFD, 0xAB, 0xE6, 0x4C, 0x81, 0x01], "vcvttpd2dq", 25, ("m", 1, 8, 4, 32, False), 32, 91, 8),
                    ([0x62, 0x61, 0xFF, 0xCF, 0xE6, 0x38], "vcvtpd2dq", 31, ("m", 0, None, 1, 0, False), 64, 175, 6),
                    ([0x62, 0xE1, 0xFD, 0x09, 0x5A, 0x00], "vcvtpd2ps", 16, ("m", 0, None, 1, 0, False), 16, 1, 6),
                    ([0x62, 0xE1, 0xFD, 0x4A, 0xE6, 0x48, 0x01], "vcvttpd2dq", 17, ("m", 0, None, 1, 64, False), 64, 98, 7),
                    ([0x62, 0xE1, 0xFF, 0xAA, 0xE6, 0x48, 0x01], "vcvtpd2dq", 17, ("m", 0, None, 1, 32, False), 32, 154, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0xFD, 0x0A, 0x5A, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE3),
                                 (2, 0x7D), (2, 0xFC), (2, 0xFE), (2, 0xF5), (2, 0xF9), (2, 0xFF),
                                 (3, 0x08), (3, 0x1A), (3, 0x02), (3, 0x6A),
                                 (4, 0x51), (4, 0x5D), (4, 0x00),
                                 (5, 0xC8), (5, 0xF8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                b = list(base); b[2] = 0xFE; b[4] = 0xE6; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vcvtpd2ps xmm17{k2=1}, [rax+16] merging, above dest width zeroed
                m = machine(mod, zmm={17: packw(OLD) | (0xFF << 300)}, k={2: 1}, mem={16: (16, packd([1.5, -2.25]))})
                m.step(dec(mod, [0x62, 0xE1, 0xFD, 0x0A, 0x5A, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], packw([fbits(1.5), OLD[1]]))
                self.assertEqual(m.xmm[17], packw([fbits(1.5), OLD[1]]))
                # vcvttpd2dq xmm25{k3=0xB}{{z}}, [rcx+r8*4+32] zeroing via SIB, trunc + invalid
                m = machine(mod, zmm={25: packw(OLD)}, k={3: 0xB}, regs={1: 0, 8: 0},
                            mem={32: (32, packd([2.9, -2.9, 2147483648.0, -0.9]))})
                m.step(dec(mod, [0x62, 0x21, 0xFD, 0xAB, 0xE6, 0x4C, 0x81, 0x01]))
                self.assertEqual(m.zmm[25], packw([2, -2, 0, 0]))
                # vcvtpd2dq ymm31{k7=0x55}{{z}}, [rax] zeroing, round half even
                m = machine(mod, zmm={31: packw(OLD)}, k={7: 0x55},
                            mem={0: (64, packd([0.5, 1.5, 2.5, 3.5, -0.5, -1.5, -2.5, 4.5]))})
                m.step(dec(mod, [0x62, 0x61, 0xFF, 0xCF, 0xE6, 0x38]))
                self.assertEqual(m.zmm[31], packw([0, 0, 2, 0, 0, 0, -2, 0]))
                # vcvtpd2ps xmm16{k1=3}, [rax] overflow to inf, QNaN quieted payload shifted
                raw = 0x7FF8000000000001 | (struct.unpack("<Q", struct.pack("<d", 1e300))[0] << 0)
                memv = struct.unpack("<Q", struct.pack("<d", 1e300))[0] | (0x7FF8000000000001 << 64)
                m = machine(mod, zmm={16: packw(OLD)}, k={1: 3}, mem={0: (16, memv)})
                m.step(dec(mod, [0x62, 0xE1, 0xFD, 0x09, 0x5A, 0x00]))
                self.assertEqual(m.zmm[16], packw([0x7F800000, 0x7FC00000]))
                # SNaN quieted, tiny underflows to zero
                memv = 0x7FF4000000000000 | (struct.unpack("<Q", struct.pack("<d", 1e-320))[0] << 64)
                m = machine(mod, zmm={16: packw(OLD)}, k={1: 3}, mem={0: (16, memv)})
                m.step(dec(mod, [0x62, 0xE1, 0xFD, 0x09, 0x5A, 0x00]))
                self.assertEqual(m.zmm[16], packw([0x7FE00000, 0]))
                # vcvttpd2dq ymm17{k2=0xA5}, [rax+64] merging
                m = machine(mod, zmm={17: packw(OLD)}, k={2: 0xA5},
                            mem={64: (64, packd([10.9, 20.9, -30.9, 40.9, 50.9, 60.9, -70.9, 80.9]))})
                m.step(dec(mod, [0x62, 0xE1, 0xFD, 0x4A, 0xE6, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], packw([10, OLD[1], -30, OLD[3], OLD[4], 60, OLD[6], 80]))
                # vcvtpd2dq xmm17{k2=5}{{z}}, [rax+32] zeroing, int32 boundaries
                m = machine(mod, zmm={17: packw(OLD)}, k={2: 5},
                            mem={32: (32, packd([2147483647.0, 2147483648.0, -2147483648.0, float("nan")]))})
                m.step(dec(mod, [0x62, 0xE1, 0xFF, 0xAA, 0xE6, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], packw([0x7FFFFFFF, 0, 0x80000000, 0]))
if __name__ == "__main__":
    unittest.main()
