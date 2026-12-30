import struct, sys, unittest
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

def pack(vals, bits=32): return sum(v << (bits * i) for i, v in enumerate(vals))
MEMD = [5, 9, 5, 5, 9, 1, 5, 9, 2, 2, 5, 9, 1, 1, 2, 5]
OLD = [0xA5A5A5A5 ^ i for i in range(16)]

def model(kind, mask, width, zero):
    elem = (1, 2, 4)[kind]; ebits = 8 * elem; emask = (1 << ebits) - 1
    mv, ov = pack(MEMD), pack(OLD); out = 0
    elems = [mv >> (ebits * i) & emask for i in range(width // elem)]
    for i in range(width // elem):
        sh = ebits * i
        if (mask >> i) & 1:
            if kind == 2:
                v = sum(1 << j for j in range(i) if elems[j] == elems[i])
            else:
                v = bin(elems[i]).count("1")
        elif zero: v = 0
        else: v = ov >> sh & emask
        out |= v << sh
    return out

class MemVpopcntbVpopcntwVpconflictd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x7D, 0x0A, 0x54, 0x48, 0x04], "vpopcntb", ("x", 17), ("m", 0, None, 1, 64, False), 16, 2, 7),
                    ([0x62, 0x22, 0xFD, 0xAB, 0x54, 0x4C, 0x81, 0x02], "vpopcntw", ("x", 25), ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16 | 64, 8),
                    ([0x62, 0x62, 0x7D, 0xCF, 0x54, 0x38], "vpopcntb", ("x", 31), ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32, 6),
                    ([0x62, 0xE2, 0xFD, 0x09, 0x54, 0x00], "vpopcntw", ("x", 16), ("m", 0, None, 1, 0, False), 16, 1 | 64, 6),
                    ([0x62, 0xE2, 0x7D, 0x0A, 0xC4, 0x48, 0x04], "vpconflictd", ("x", 17), ("m", 0, None, 1, 64, False), 16, 2 | 128, 7),
                    ([0x62, 0x22, 0x7D, 0xAB, 0xC4, 0x4C, 0x81, 0x02], "vpconflictd", ("x", 25), ("m", 1, 8, 4, 64, False), 32, 3 | 8 | 16 | 128, 8),
                    ([0x62, 0x62, 0x7D, 0xCF, 0xC4, 0x38], "vpconflictd", ("x", 31), ("m", 0, None, 1, 0, False), 64, 7 | 8 | 32 | 128, 6),
                    ([0x62, 0xE2, 0x7D, 0x2A, 0x54, 0x48, 0x01], "vpopcntb", ("x", 17), ("m", 0, None, 1, 32, False), 32, 2 | 16, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, a, b, width, cc, size))
                base = [0x62, 0xE2, 0x7D, 0x0A, 0x54, 0x48, 0x04]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0),
                                 (2, 0x7C), (2, 0x7E), (2, 0x7F), (2, 0x75), (2, 0x6D),
                                 (3, 0x1A), (3, 0x02), (3, 0x6A), (3, 0x08),
                                 (4, 0x55), (4, 0xFF), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                # vpconflictq (W=1, opcode C4) is a different instruction
                b = list(base); b[2] = 0xFD; b[4] = 0xC4; bad.append(b)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpopcntb xmm17{k2=0xA5A5}, [rax+64] merging, upper zeroed
                m = machine(mod, zmm={17: pack(OLD[:4]) | (0xFF << 200)},
                            k={2: 0xA5A5}, mem={64: (16, pack(MEMD[:4]))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x0A, 0x54, 0x48, 0x04]))
                self.assertEqual(m.zmm[17], model(0, 0xA5A5, 16, False))
                self.assertEqual(m.xmm[17], model(0, 0xA5A5, 16, False))
                # vpopcntw ymm25{k3=0x5A5A}{z}, SIB mem zeroing
                m = machine(mod, zmm={25: pack(OLD[:8])},
                            k={3: 0x5A5A}, regs={1: 0, 8: 0}, mem={64: (32, pack(MEMD[:8]))})
                m.step(dec(mod, [0x62, 0x22, 0xFD, 0xAB, 0x54, 0x4C, 0x81, 0x02]))
                self.assertEqual(m.zmm[25], model(1, 0x5A5A, 32, True))
                # vpopcntb zmm31{k7}{z}, [rax] zeroing, 64 byte lanes
                mask64 = 0xA5A5A5A55A5A5A5A
                m = machine(mod, zmm={31: pack(OLD)},
                            k={7: mask64}, mem={0: (64, pack(MEMD))})
                m.step(dec(mod, [0x62, 0x62, 0x7D, 0xCF, 0x54, 0x38]))
                self.assertEqual(m.zmm[31], model(0, mask64, 64, True))
                # vpopcntw xmm16{k1=0x55}, [rax] merging
                m = machine(mod, zmm={16: pack(OLD[:4])},
                            k={1: 0x55}, mem={0: (16, pack(MEMD[:4]))})
                m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x09, 0x54, 0x00]))
                self.assertEqual(m.zmm[16], model(1, 0x55, 16, False))
                # vpconflictd xmm17{k2=0xA}, [rax+64] merging
                m = machine(mod, zmm={17: pack(OLD[:4])},
                            k={2: 0xA}, mem={64: (16, pack(MEMD[:4]))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x0A, 0xC4, 0x48, 0x04]))
                self.assertEqual(m.zmm[17], model(2, 0xA, 16, False))
                # vpconflictd ymm25{k3=0xA5}{z}, SIB mem zeroing
                m = machine(mod, zmm={25: pack(OLD[:8])},
                            k={3: 0xA5}, regs={1: 0, 8: 0}, mem={64: (32, pack(MEMD[:8]))})
                m.step(dec(mod, [0x62, 0x22, 0x7D, 0xAB, 0xC4, 0x4C, 0x81, 0x02]))
                self.assertEqual(m.zmm[25], model(2, 0xA5, 32, True))
                # vpconflictd zmm31{k7=0xA5A5}{z}, [rax] zeroing (native-checked values)
                m = machine(mod, zmm={31: pack(OLD)},
                            k={7: 0xA5A5}, mem={0: (64, pack(MEMD))})
                m.step(dec(mod, [0x62, 0x62, 0x7D, 0xCF, 0xC4, 0x38]))
                self.assertEqual(m.zmm[31], model(2, 0xA5A5, 64, True))
                # vpopcntb ymm17{k2}, [rax+32] merging
                m = machine(mod, zmm={17: pack(OLD[:8])},
                            k={2: 0x12345678}, mem={32: (32, pack(MEMD[:8]))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x2A, 0x54, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], model(0, 0x12345678, 32, False))
                # vpconflictd ymm20{k5}, rip-rel mem decode
                row = dec(mod, [0x62, 0xE2, 0x7D, 0x2D, 0xC4, 0x25, 0x10, 0, 0, 0])
                self.assertEqual((row.op, row.a, row.width), ("vpconflictd", ("x", 20), 32))
if __name__ == "__main__":
    unittest.main()
