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

DLOW = 0xD1111111DEADBEEF
SUPPER = (0x5000000000000001 << 64) | 0x5000000000000001
def model(mbits):
    bits = struct.unpack("<Q", struct.pack("<d", float(mbits)))[0]
    return (SUPPER & ~0xFFFFFFFFFFFFFFFF) | bits

class UnmaskedMemDestAbove15Vcvtusi2sd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0xD7, 0x08, 0x7B, 0x48, 0x04], "vcvtusi2sd", 17, ("m", 0, None, 1, 32, False), 16, 5 << 8, 7),
                    ([0x62, 0x21, 0xAF, 0x00, 0x7B, 0x4C, 0x81, 0x08], "vcvtusi2sd", 25, ("m", 1, 8, 4, 64, False), 16, 26 << 8, 8),
                    ([0x62, 0x61, 0x8F, 0x00, 0x7B, 0x38], "vcvtusi2sd", 31, ("m", 0, None, 1, 0, False), 16, 30 << 8, 6),
                    ([0x62, 0xE1, 0xD7, 0x08, 0x7B, 0x48, 0x10], "vcvtusi2sd", 17, ("m", 0, None, 1, 128, False), 16, 5 << 8, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0xD7, 0x08, 0x7B, 0x48, 0x04]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE3),
                                 (2, 0x57), (2, 0xD6), (2, 0xD5), (2, 0xD4),
                                 (2, 0xD3), (3, 0x18), (3, 0x09), (3, 0x0A),
                                 (3, 0x88), (3, 0x28), (3, 0x48), (3, 0x68),
                                 (4, 0x7A), (4, 0x5A), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0xF2] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mbits in [0, 1, 2, 3, 9007199254740992, 9007199254740993,
                              9007199254740995, 9007199254740997, 1 << 63,
                              (1 << 63) + 512, (1 << 63) + 1536,
                              0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFC00,
                              0xFFFFFFFFFFFFF800, 12345678901234567890]:
                    m = machine(mod, zmm={17: (0xD000000000000000 << 64) | DLOW | (0xFF << 200),
                                          5: SUPPER},
                                mem={32: (8, mbits)})
                    m.step(dec(mod, [0x62, 0xE1, 0xD7, 0x08, 0x7B, 0x48, 0x04]))
                    want = model(mbits)
                    self.assertEqual(m.zmm[17], want)
                    self.assertEqual(m.xmm[17], want)
                m = machine(mod, zmm={31: (0xD000000000000000 << 64) | DLOW, 30: SUPPER},
                            mem={0: (8, 0xFFFFFFFFFFFFFFFF)})
                m.step(dec(mod, [0x62, 0x61, 0x8F, 0x00, 0x7B, 0x38]))
                self.assertEqual(m.zmm[31], model(0xFFFFFFFFFFFFFFFF))
                self.assertEqual(m.zmm[31] & 0xFFFFFFFFFFFFFFFF, 0x43F0000000000000)
if __name__ == "__main__":
    unittest.main()
