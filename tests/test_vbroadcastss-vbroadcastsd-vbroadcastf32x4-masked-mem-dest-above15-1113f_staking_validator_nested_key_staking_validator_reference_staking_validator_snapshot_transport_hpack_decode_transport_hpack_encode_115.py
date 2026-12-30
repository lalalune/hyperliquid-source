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

def pack(vals): return sum(v << (64 * i) for i, v in enumerate(vals))
OLD = [0xA5A5A5A5A5A5A5A5 ^ (i * 0x0101010101010101) for i in range(8)]
SS = 0x11223344
SD = 0x1122334455667788
CHUNK = [0x11111111, 0x22222222, 0x33333333, 0x44444444]
def model(kind, mask, width, zero):
    elem = (4, 8, 4)[kind]; ebits = 8 * elem; emask = (1 << ebits) - 1
    ov = pack(OLD); out = 0
    for i in range(width // elem):
        sh = ebits * i
        if (mask >> i) & 1:
            v = (SS, SD, CHUNK[i % 4])[kind] & emask
        elif zero: v = 0
        else: v = ov >> sh & emask
        out |= v << sh
    return out

class MaskedMemDestAbove15VbroadcastssVbroadcastsdVbroadcastf32x4(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x7D, 0x0A, 0x18, 0x48, 0x01], "vbroadcastss", 17, ("m", 0, None, 1, 4, False), 16, 2, 7),
                    ([0x62, 0xE2, 0x7D, 0x2A, 0x18, 0x48, 0x01], "vbroadcastss", 17, ("m", 0, None, 1, 4, False), 32, 2 | 16, 7),
                    ([0x62, 0xE2, 0x7D, 0x4A, 0x18, 0x48, 0x01], "vbroadcastss", 17, ("m", 0, None, 1, 4, False), 64, 2 | 32, 7),
                    ([0x62, 0x22, 0xFD, 0xAB, 0x19, 0x4C, 0x81, 0x01], "vbroadcastsd", 25, ("m", 1, 8, 4, 8, False), 32, 3 | 8 | 16 | 64, 8),
                    ([0x62, 0x62, 0xFD, 0xCF, 0x19, 0x38], "vbroadcastsd", 31, ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32 | 64, 6),
                    ([0x62, 0xE2, 0x7D, 0x2A, 0x1A, 0x48, 0x01], "vbroadcastf32x4", 17, ("m", 0, None, 1, 16, False), 32, 2 | 16 | 128, 7),
                    ([0x62, 0xE2, 0x7D, 0x4A, 0x1A, 0x48, 0x01], "vbroadcastf32x4", 17, ("m", 0, None, 1, 16, False), 64, 2 | 32 | 128, 7),
                    ([0x62, 0xE2, 0x7D, 0x4D, 0x18, 0x25, 0x10, 0, 0, 0], "vbroadcastss", 20, ("m", None, None, 1, 26, False), 64, 5 | 32, 10),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0x7D, 0x4A, 0x18, 0x48, 0x01]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0),
                                 (2, 0x7C), (2, 0x7E), (2, 0x79), (2, 0x75), (2, 0xFD),
                                 (3, 0x48), (3, 0x5A), (3, 0x42), (3, 0x6A),
                                 (4, 0x19), (4, 0x1B), (4, 0xFF), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                bad.append([0x62, 0x62, 0xFD, 0x8B, 0x19, 0x38])  # sd 128 form
                bad.append([0x62, 0xE2, 0x7D, 0x0A, 0x1A, 0x48, 0x01])  # f32x4 128 form
                bad.append([0x62, 0x62, 0x7D, 0xCF, 0x19, 0x38])  # sd W0
                bad.append([0x62, 0xE2, 0xFD, 0x4A, 0x1A, 0x48, 0x01])  # f32x4 W1
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                m = machine(mod, zmm={17: pack(OLD)}, k={2: 0x5}, mem={4: (4, SS)})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x0A, 0x18, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(0, 0x5, 16, False))
                self.assertEqual(m.xmm[17], model(0, 0x5, 16, False) & ((1 << 128) - 1))
                m = machine(mod, zmm={17: pack(OLD)}, k={2: 0xA5}, mem={4: (4, SS)})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x2A, 0x18, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(0, 0xA5, 32, False))
                m = machine(mod, zmm={17: pack(OLD)}, k={2: 0xA5A5}, mem={4: (4, SS)})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x4A, 0x18, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(0, 0xA5A5, 64, False))
                m = machine(mod, zmm={25: pack(OLD)}, k={3: 0xA5}, regs={1: 0, 8: 0}, mem={8: (8, SD)})
                m.step(dec(mod, [0x62, 0x22, 0xFD, 0xAB, 0x19, 0x4C, 0x81, 0x01]))
                self.assertEqual(m.zmm[25], model(1, 0xA5, 32, True))
                m = machine(mod, zmm={31: pack(OLD)}, k={7: 0xA5}, mem={0: (8, SD)})
                m.step(dec(mod, [0x62, 0x62, 0xFD, 0xCF, 0x19, 0x38]))
                self.assertEqual(m.zmm[31], model(1, 0xA5, 64, True))
                chunk = sum(v << (32 * i) for i, v in enumerate(CHUNK))
                m = machine(mod, zmm={17: pack(OLD)}, k={2: 0xA5}, mem={16: (16, chunk)})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x2A, 0x1A, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(2, 0xA5, 32, False))
                m = machine(mod, zmm={17: pack(OLD)}, k={2: 0x85A5}, mem={16: (16, chunk)})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x4A, 0x1A, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(2, 0x85A5, 64, False))
if __name__ == "__main__":
    unittest.main()
