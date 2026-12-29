import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
import transport_lz4_compress_115  # noqa: E402
MODULES = [staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115, transport_lz4_compress_115]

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

def packd(vals):
    return sum(struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i) for i, v in enumerate(vals))

class MaskedMemDestAbove15VdivpdVmaxpdVminpd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0xED, 0x42, 0x5E, 0x48, 0x01], "vdivpd", 17, ("m", 0, None, 1, 64, False), 64, 4642, 7),
                    ([0x62, 0x21, 0xAD, 0xA3, 0x5F, 0x4C, 0x81, 0x01], "vmaxpd", 25, ("m", 1, 8, 4, 32, False), 32, 6747, 8),
                    ([0x62, 0xE1, 0xED, 0x02, 0x5D, 0x48, 0x01], "vminpd", 17, ("m", 0, None, 1, 16, False), 16, 4738, 7),
                    ([0x62, 0x61, 0x8D, 0x87, 0x5E, 0x38], "vdivpd", 31, ("m", 0, None, 1, 0, False), 16, 7695, 6),
                    ([0x62, 0xE1, 0xD5, 0x4A, 0x5F, 0x48, 0x01], "vmaxpd", 17, ("m", 0, None, 1, 64, False), 64, 1378, 7),
                    ([0x62, 0x21, 0xDD, 0xAB, 0x5D, 0x4C, 0x81, 0x01], "vminpd", 25, ("m", 1, 8, 4, 32, False), 32, 1179, 8),
                    ([0x62, 0xE1, 0x85, 0x41, 0x5E, 0x22], "vdivpd", 20, ("m", 2, None, 1, 0, False), 64, 7969, 6),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0xED, 0x42, 0x5E, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0),
                                 (2, 0x6D), (2, 0xEC), (2, 0xE9), (2, 0xEF),
                                 (3, 0x52), (3, 0x40), (3, 0x62),
                                 (4, 0x58), (4, 0x5A), (4, 0x50),
                                 (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vdivpd zmm17{k2=0xA5}, zmm18, [rax+64] merging, per-qword mask
                dest = [100.0 * (i + 1) for i in range(8)]
                srcv = [1.5 + i for i in range(8)]
                memv = [10.0 * (i + 1) for i in range(8)]
                k = 0xA5
                m = machine(mod, zmm={17: packd(dest), 18: packd(srcv)}, k={2: k}, mem={64: (64, packd(memv))})
                m.step(dec(mod, [0x62, 0xE1, 0xED, 0x42, 0x5E, 0x48, 0x01]))
                want = [srcv[i] / memv[i] if (k >> i) & 1 else dest[i] for i in range(8)]
                self.assertEqual(m.zmm[17], packd(want))
                self.assertEqual(m.xmm[17], packd(want) & ((1 << 128) - 1))
                # vmaxpd ymm25{k3=5}{z}, ymm26, [rcx+r8*4+32] zeroing
                m = machine(mod, zmm={25: packd([1, 1, 1, 1]), 26: packd([40, 60, 20, 90])}, k={3: 5}, regs={1: 0, 8: 0}, mem={32: (32, packd([50, 10, 70, 10]))})
                m.step(dec(mod, [0x62, 0x21, 0xAD, 0xA3, 0x5F, 0x4C, 0x81, 0x01]))
                self.assertEqual(m.zmm[25], packd([50, 0, 70, 0]))
                # vminpd xmm17{k2=1}, xmm18, [rax+16] merging, upper zeroed
                m = machine(mod, zmm={17: packd([7, 8]) | (0xFF << 200), 18: packd([3, 4])}, k={2: 1}, mem={16: (16, packd([2.5, 9]))})
                m.step(dec(mod, [0x62, 0xE1, 0xED, 0x02, 0x5D, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], packd([2.5, 8]))
                # vdivpd xmm31{k7=2}{z}, xmm30, [rax] zeroing
                m = machine(mod, zmm={31: packd([1, 1]), 30: packd([-1.5, 2])}, k={7: 2}, mem={0: (16, packd([0.5, -5]))})
                m.step(dec(mod, [0x62, 0x61, 0x8D, 0x87, 0x5E, 0x38]))
                self.assertEqual(m.zmm[31], packd([0, -0.4]))
                # vmaxpd zmm17{k2=0x81}, zmm5, [rax+64] merging, src1 below 16
                srcv = [100.0 + i for i in range(8)]
                memv = [150.0 if i % 2 == 0 else 0.5 * (i + 1) for i in range(8)]
                dest = [float(i) for i in range(8)]
                m = machine(mod, zmm={17: packd(dest), 5: packd(srcv)}, k={2: 0x81}, mem={64: (64, packd(memv))})
                m.step(dec(mod, [0x62, 0xE1, 0xD5, 0x4A, 0x5F, 0x48, 0x01]))
                want = [max(srcv[i], memv[i]) if (0x81 >> i) & 1 else dest[i] for i in range(8)]
                self.assertEqual(m.zmm[17], packd(want))
                # vminpd ymm25{k3=0xA}{z}, ymm4, [rcx+r8*4+32] zeroing, src1 below 16
                m = machine(mod, zmm={25: packd([1, 1, 1, 1]), 4: packd([2, 3, 4, 5])}, k={3: 0xA}, regs={1: 0, 8: 0}, mem={32: (32, packd([10, 10, 10, 10]))})
                m.step(dec(mod, [0x62, 0x21, 0xDD, 0xAB, 0x5D, 0x4C, 0x81, 0x01]))
                self.assertEqual(m.zmm[25], packd([0, 3, 0, 5]))
if __name__ == "__main__":
    unittest.main()
