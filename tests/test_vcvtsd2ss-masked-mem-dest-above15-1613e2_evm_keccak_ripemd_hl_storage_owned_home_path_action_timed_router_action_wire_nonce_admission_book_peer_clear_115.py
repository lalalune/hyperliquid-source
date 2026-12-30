import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import evm_keccak_ripemd_115  # noqa: E402
import hl_storage_owned_home_path_115  # noqa: E402
import action_timed_router_115  # noqa: E402
import action_wire_nonce_admission_115  # noqa: E402
import book_peer_clear_115  # noqa: E402
MODULES = [evm_keccak_ripemd_115, hl_storage_owned_home_path_115, action_timed_router_115, action_wire_nonce_admission_115, book_peer_clear_115]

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

def cvt(bits):
    sign = bits >> 63 & 1; exp = bits >> 52 & 0x7FF; mant = bits & ((1 << 52) - 1)
    if exp == 0x7FF and mant:
        return sign << 31 | 0x7F800000 | 0x400000 | mant >> 29
    if exp == 0x7FF:
        return sign << 31 | 0x7F800000
    if not exp:
        return sign << 31
    e = exp - 1023; sig = (1 << 52) | mant
    shift = 29 if e >= -126 else -e - 97
    m = sig >> shift; rem = sig & ((1 << shift) - 1); half = 1 << (shift - 1)
    if rem > half or rem == half and m & 1:
        m += 1
    if e >= -126:
        if m == 1 << 24:
            m >>= 1; e += 1
        if e > 127:
            return sign << 31 | 0x7F800000
        return sign << 31 | e + 127 << 23 | m & 0x7FFFFF
    return sign << 31 | m

SRC = (0x1122334455667788 << 64) | 0xA5A5A5A5DEADBEEF
OLD = (0x99AABBCCDDEEFF00 << 64) | 0x3F80000040000000 | (0xFF << 300)
UPPER = SRC & ~0xFFFFFFFF & ((1 << 128) - 1)

class MaskedMemDestAbove15Vcvtsd2ss(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0xD7, 0x0A, 0x5A, 0x48, 0x04], "vcvtsd2ss", 17, ("m", 0, None, 1, 32, False), 8, 2 | 5 << 8, 7),
                    ([0x62, 0x21, 0xAF, 0x83, 0x5A, 0x4C, 0x81, 0x08], "vcvtsd2ss", 25, ("m", 1, 8, 4, 64, False), 8, 3 | 8 | 26 << 8, 8),
                    ([0x62, 0x61, 0x8F, 0x87, 0x5A, 0x38], "vcvtsd2ss", 31, ("m", 0, None, 1, 0, False), 8, 7 | 8 | 30 << 8, 6),
                    ([0x62, 0xE1, 0xD7, 0x0A, 0x5A, 0x48, 0x01], "vcvtsd2ss", 17, ("m", 0, None, 1, 8, False), 8, 2 | 5 << 8, 7),
                    ([0x62, 0x61, 0x8F, 0x07, 0x5A, 0x38], "vcvtsd2ss", 31, ("m", 0, None, 1, 0, False), 8, 7 | 30 << 8, 6),
                    ([0x62, 0xE1, 0xD7, 0x8A, 0x5A, 0x48, 0x04], "vcvtsd2ss", 17, ("m", 0, None, 1, 32, False), 8, 2 | 8 | 5 << 8, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0xD7, 0x0A, 0x5A, 0x48, 0x04]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE3),
                                 (2, 0x57), (2, 0xD3), (2, 0xD6), (2, 0xD5), (2, 0xD4),
                                 (3, 0x1A), (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x08),
                                 (4, 0x5B), (4, 0x59), (4, 0x2A),
                                 (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask, zero in [(1, False), (0, False), (0, True), (0xFE, True), (0xFF, True), (0xFE, False), (2, True)]:
                    p2 = 0x87 if zero else 0x07
                    m = machine(mod, zmm={31: OLD, 30: SRC},
                                k={7: mask}, mem={0: (8, 0x4010000000000000)})
                    m.step(dec(mod, [0x62, 0x61, 0x8F, p2, 0x5A, 0x38]))
                    if mask & 1: low = cvt(0x4010000000000000)
                    elif zero: low = 0
                    else: low = OLD & 0xFFFFFFFF
                    self.assertEqual(m.zmm[31], low | UPPER)
                    self.assertEqual(m.xmm[31], low | UPPER)
                vals = [0x3FF0000000000000, 0xBFF0000000000000, 0x400921FB54442D18,
                        0x3FB999999999999A, 0x0000000000000000, 0x8000000000000000,
                        0x7FF0000000000000, 0xFFF0000000000000, 0x7FF8000000000001,
                        0x7FF0000000000001, 0xFFF8123456789ABC, 0x7FF4000000000000,
                        0x7FEFFFFFFFFFFFFF, 0x47EFFFFFE0000000, 0x47EFFFFFEFFFFFFF,
                        0x47EFFFFF00000000, 0x47F0000000000000, 0xC7EFFFFFE0000000,
                        0x3810000000000000, 0x3800000000000000, 0x36A0000000000000,
                        0x3690000000000000, 0x3680000000000000, 0x367FFFFFFFFFFFFF,
                        0x0000000000000001, 0x000FFFFFFFFFFFFF, 0x0010000000000000,
                        0x3FF0000000000001, 0x3FF0000010000000, 0x3FF0000018000000,
                        0x3FF0000028000000, 0x4020000000000000, 0xC020000000000000,
                        0x4330000000000000, 0x44B52D02C7E14AF6]
                for mem64 in vals:
                    m = machine(mod, zmm={31: OLD, 30: SRC},
                                k={7: 1}, mem={0: (8, mem64)})
                    m.step(dec(mod, [0x62, 0x61, 0x8F, 0x07, 0x5A, 0x38]))
                    self.assertEqual(m.zmm[31], cvt(mem64) | UPPER, hex(mem64))
                m = machine(mod, zmm={17: OLD, 5: SRC},
                            k={2: 1}, mem={32: (8, 0x400921FB54442D18)})
                m.step(dec(mod, [0x62, 0xE1, 0xD7, 0x0A, 0x5A, 0x48, 0x04]))
                self.assertEqual(m.zmm[17], cvt(0x400921FB54442D18) | UPPER)
if __name__ == "__main__":
    unittest.main()
