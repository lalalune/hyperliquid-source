import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import action_timed_router_115  # noqa: E402
import action_wire_nonce_admission_115  # noqa: E402
import book_peer_clear_115  # noqa: E402
import evm_blake2f_compress115  # noqa: E402
import fees_credit_caller_115  # noqa: E402
MODULES = [action_timed_router_115, action_wire_nonce_admission_115, book_peer_clear_115, evm_blake2f_compress115, fees_credit_caller_115]

class FakeMemory:
    def __init__(self): self.mem = {}
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")

def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, k=None, mem=None, regs=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 16; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (regs or {}).items(): m.regs[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    for addr, (count, value) in (mem or {}).items(): m.memory.write(addr, count, value)
    return m

def classify(bits, imm):
    sign = bits >> 31 & 1; exp = bits >> 23 & 0xFF; mant = bits & 0x7FFFFF
    if exp == 0xFF and mant:
        cls = 0x01 if mant & 0x400000 else 0x80
    elif exp == 0xFF:
        cls = 0x10 if sign else 0x08
    elif not exp and not mant:
        cls = 0x04 if sign else 0x02
    else:
        cls = (0x20 if not exp else 0) | (0x40 if sign else 0)
    return 1 if cls & imm else 0

class MaskedMemVfpclassss(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xF3, 0x7D, 0x0A, 0x67, 0x48, 0x08, 0xFF], 1, ("m", 0, None, 1, 32, False), 2 | 0xFF << 8, 8),
                    ([0x62, 0xB3, 0x7D, 0x0F, 0x67, 0x6C, 0x81, 0x10, 0x81], 5, ("m", 1, 8, 4, 64, False), 7 | 0x81 << 8, 9),
                    ([0x62, 0xF3, 0x7D, 0x09, 0x67, 0x38, 0x01], 7, ("m", 0, None, 1, 0, False), 1 | 1 << 8, 7),
                    ([0x62, 0xF3, 0x7D, 0x0B, 0x67, 0x15, 0x10, 0, 0, 0, 0x02], 2, ("m", None, None, 1, 27, False), 3 | 2 << 8, 11),
                    ([0x62, 0xF3, 0x7D, 0x0C, 0x67, 0x58, 0xFF, 0x40], 3, ("m", 0, None, 1, -4, False), 4 | 0x40 << 8, 8),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vfpclassss", ("k", a), b, 4, cc, size))
                base = [0x62, 0xF3, 0x7D, 0x0A, 0x67, 0x48, 0x08, 0xFF]
                bad = []
                for idx, val in [(1, 0x73), (1, 0xE3), (1, 0xFB), (1, 0xF2), (1, 0xF1), (1, 0xF0), (1, 0xF7),
                                 (2, 0xFD), (2, 0x75), (2, 0x79), (2, 0x7E), (2, 0x7F), (2, 0x7C), (2, 0x05),
                                 (3, 0x8A), (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x02), (3, 0x08),
                                 (4, 0x66), (4, 0x68),
                                 (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                vals = [0, 0x80000000, 0x3F800000, 0xBF800000, 0x7F800000, 0xFF800000,
                        0x7FC00000, 0xFFC12345, 0x7F800001, 0xFFA00000, 1, 0x80000001,
                        0x007FFFFF, 0x807FFFFF, 0x00800000, 0x80800000, 2]
                for bits in vals:
                    for imm in [0, 1, 2, 4, 8, 16, 32, 64, 128, 0xFF, 0x5A, 0xA5]:
                        for mask in [0, 1, 2, 3, 0xFE, 0xFF]:
                            m = machine(mod, k={5: 0xFFFF, 7: mask}, mem={0: (4, bits)})
                            m.step(dec(mod, [0x62, 0xF3, 0x7D, 0x0F, 0x67, 0x28, imm]))
                            self.assertEqual(m.k[5], classify(bits, imm) & mask & 1,
                                             (hex(bits), imm, mask))
                for preset in range(4):
                    m = machine(mod, k={1: preset}, mem={0: (4, 0)})
                    m.step(dec(mod, [0x62, 0xF3, 0x7D, 0x09, 0x67, 0x08, 0xFF]))
                    self.assertEqual(m.k[1], preset & 1)
                m = machine(mod, k={1: 0xFFFF, 2: 1}, mem={32: (4, 0xBF800000)})
                m.step(dec(mod, [0x62, 0xF3, 0x7D, 0x0A, 0x67, 0x48, 0x08, 0x40]))
                self.assertEqual(m.k[1], 1)
if __name__ == "__main__":
    unittest.main()
