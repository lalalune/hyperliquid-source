import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
import transport_lz4_compress_115  # noqa: E402
import transport_peer_json_115  # noqa: E402
MODULES = [staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115, transport_lz4_compress_115, transport_peer_json_115]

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

def packq(vals): return sum((v & 0xFFFFFFFFFFFFFFFF) << (64 * i) for i, v in enumerate(vals))
def packd(vals): return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(vals))

class MaskedMemDestAbove15PermilpsPermilpdPermq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE3, 0x7D, 0x4A, 0x04, 0x48, 0x01, 0x1B], "vpermilps", 17, ("m", 0, None, 1, 64, False), 64, 6946, 8),
                    ([0x62, 0x23, 0x7D, 0xAB, 0x04, 0x4C, 0x81, 0x01, 0xE4], "vpermilps", 25, ("m", 1, 8, 4, 32, False), 32, 58395, 9),
                    ([0x62, 0xE3, 0x7D, 0x09, 0x04, 0x00, 0x1B], "vpermilps", 16, ("m", 0, None, 1, 0, False), 16, 6913, 7),
                    ([0x62, 0x63, 0xFD, 0x8F, 0x05, 0x38, 0x02], "vpermilpd", 31, ("m", 0, None, 1, 0, False), 16, 591, 7),
                    ([0x62, 0xE3, 0xFD, 0x4A, 0x05, 0x48, 0x01, 0x0D], "vpermilpd", 17, ("m", 0, None, 1, 64, False), 64, 3426, 8),
                    ([0x62, 0xE3, 0xFD, 0x4A, 0x00, 0x48, 0x01, 0x1B], "vpermq", 17, ("m", 0, None, 1, 64, False), 64, 7074, 8),
                    ([0x62, 0x63, 0xFD, 0xAB, 0x00, 0x08, 0x1B], "vpermq", 25, ("m", 0, None, 1, 0, False), 32, 7067, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE3, 0x7D, 0x4A, 0x04, 0x48, 0x01, 0x1B]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xE7),
                                 (2, 0xFD), (2, 0x75), (2, 0x79), (2, 0x7C), (2, 0x7E),
                                 (3, 0x5A), (3, 0x42), (3, 0x48), (3, 0x6A),
                                 (4, 0x05), (4, 0x00),
                                 (5, 0xC8), (5, 0xF8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                b = [0x62, 0xE3, 0xFD, 0x0A, 0x00, 0x48, 0x01, 0x1B]; bad.append(b)
                b = [0x62, 0xE3, 0x7D, 0x4A, 0x05, 0x48, 0x01, 0x0D]; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpermilps zmm17{k2=0xA5A5}, [rax+64], 0x1b merging, per-128-lane dword permute
                src = [100 + i for i in range(16)]
                old = [200 + i for i in range(16)]
                m = machine(mod, zmm={17: packd(old)}, k={2: 0xA5A5},
                            mem={64: (64, packd(src))})
                m.step(dec(mod, [0x62, 0xE3, 0x7D, 0x4A, 0x04, 0x48, 0x01, 0x1B]))
                exp = [src[(i // 4) * 4 + (0x1B >> (2 * (i % 4)) & 3)] if 0xA5A5 >> i & 1 else old[i] for i in range(16)]
                self.assertEqual(exp[:4], [103, old[1], 101, old[3]])
                self.assertEqual(m.zmm[17], packd(exp))
                self.assertEqual(m.xmm[17], packd(exp) & ((1 << 128) - 1))
                # vpermilps ymm25{k3}{z}, [rcx+r8*4+32], 0xe4 zeroing via SIB
                src = [1000 + i for i in range(8)]
                m = machine(mod, zmm={25: packd([3000 + i for i in range(8)])}, k={3: 0xA5},
                            regs={1: 0, 8: 0}, mem={32: (32, packd(src))})
                m.step(dec(mod, [0x62, 0x23, 0x7D, 0xAB, 0x04, 0x4C, 0x81, 0x01, 0xE4]))
                exp = [src[(i // 4) * 4 + (0xE4 >> (2 * (i % 4)) & 3)] if 0xA5 >> i & 1 else 0 for i in range(8)]
                self.assertEqual(m.zmm[25], packd(exp))
                # vpermilps xmm16{k1=1}, [rax], 0x1b merging, above width zeroed
                m = machine(mod, zmm={16: packd([10, 11, 12, 13]) | (0xFF << 200)}, k={1: 1},
                            mem={0: (16, packd([100, 101, 102, 103]))})
                m.step(dec(mod, [0x62, 0xE3, 0x7D, 0x09, 0x04, 0x00, 0x1B]))
                self.assertEqual(m.zmm[16], packd([103, 11, 12, 13]))
                # vpermilpd xmm31{k7}{z}, [rax], 0x02 zeroing: q0 from src q0, q1 from src q1
                m = machine(mod, zmm={31: packq([900, 901])}, k={7: 0x2},
                            mem={0: (16, packq([500, 501]))})
                m.step(dec(mod, [0x62, 0x63, 0xFD, 0x8F, 0x05, 0x38, 0x02]))
                self.assertEqual(m.zmm[31], packq([0, 501]))
                # vpermilpd zmm17{k2=0xA5}, [rax+64], 0x0d merging, imm bit i per qword
                srcq = [500 + i for i in range(8)]
                oldq = [900 + i for i in range(8)]
                m = machine(mod, zmm={17: packq(oldq)}, k={2: 0xA5},
                            mem={64: (64, packq(srcq))})
                m.step(dec(mod, [0x62, 0xE3, 0xFD, 0x4A, 0x05, 0x48, 0x01, 0x0D]))
                expq = [srcq[(i // 2) * 2 + (0x0D >> i & 1)] if 0xA5 >> i & 1 else oldq[i] for i in range(8)]
                self.assertEqual([srcq[(i // 2) * 2 + (0x0D >> i & 1)] for i in range(8)],
                                 [501, 500, 503, 503, 504, 504, 506, 506])
                self.assertEqual(m.zmm[17], packq(expq))
                # vpermq zmm17{k2=0xA5}, [rax+64], 0x1b merging, upper selectors +4
                m = machine(mod, zmm={17: packq(oldq)}, k={2: 0xA5},
                            mem={64: (64, packq(srcq))})
                m.step(dec(mod, [0x62, 0xE3, 0xFD, 0x4A, 0x00, 0x48, 0x01, 0x1B]))
                expq = [srcq[(0x1B >> (2 * (i % 4)) & 3) + (4 if i >= 4 else 0)] if 0xA5 >> i & 1 else oldq[i] for i in range(8)]
                self.assertEqual(expq, [503, oldq[1], 501, oldq[3], oldq[4], 506, oldq[6], 504])
                self.assertEqual(m.zmm[17], packq(expq))
                # vpermq ymm25{k3}{z}, [rax], 0x1b zeroing
                m = machine(mod, zmm={25: packq([900, 901, 902, 903])}, k={3: 0x5},
                            mem={0: (32, packq([500, 501, 502, 503]))})
                m.step(dec(mod, [0x62, 0x63, 0xFD, 0xAB, 0x00, 0x08, 0x1B]))
                self.assertEqual(m.zmm[25], packq([503, 0, 501, 0]))
if __name__ == "__main__":
    unittest.main()
