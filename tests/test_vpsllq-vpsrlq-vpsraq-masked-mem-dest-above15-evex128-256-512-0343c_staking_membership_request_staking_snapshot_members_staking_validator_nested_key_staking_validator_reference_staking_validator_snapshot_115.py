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

def pack(vals, bits=64):
    return sum((v & ((1 << bits) - 1)) << (bits * i) for i, v in enumerate(vals))

def shiftq(mem, kind, imm):
    out = []
    for v in mem:
        v &= (1 << 64) - 1
        if imm >= 64:
            out.append(((1 << 64) - 1) if kind == 2 and v >> 63 else 0)
        elif kind == 0:
            out.append((v << imm) & ((1 << 64) - 1))
        elif kind == 1:
            out.append(v >> imm)
        else:
            out.append(((v - (1 << 64)) if v >> 63 else v) >> imm & ((1 << 64) - 1))
    return out

class MaskedMemDestAbove15VpsllqVpsrlqVpsraq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xF1, 0xF5, 0x42, 0x73, 0x70, 0x01, 0x05], "vpsllq", 17, ("m", 0, None, 1, 64, False), 64, 1314, 8),
                    ([0x62, 0xB1, 0xB5, 0xA3, 0x73, 0x54, 0x81, 0x01, 0x09], "vpsrlq", 25, ("m", 1, 8, 4, 32, False), 32, 2395, 9),
                    ([0x62, 0xF1, 0xF5, 0x02, 0x72, 0x60, 0x01, 0x11], "vpsraq", 17, ("m", 0, None, 1, 16, False), 16, 4482, 8),
                    ([0x62, 0xF1, 0x85, 0x87, 0x73, 0x10, 0xFF], "vpsrlq", 31, ("m", 0, None, 1, 0, False), 16, 65359, 7),
                    ([0x62, 0xF1, 0xF5, 0x42, 0x72, 0x60, 0x01, 0x3F], "vpsraq", 17, ("m", 0, None, 1, 64, False), 64, 16290, 8),
                    ([0x62, 0xB1, 0xB5, 0xA3, 0x73, 0x74, 0x81, 0x01, 0x09], "vpsllq", 25, ("m", 1, 8, 4, 32, False), 32, 2331, 9),
                    ([0x62, 0xE1, 0xF5, 0x42, 0x73, 0x70, 0x01, 0x05], "vpsllq", 17, ("m", 0, None, 1, 64, False), 64, 1314, 8),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xF1, 0xF5, 0x42, 0x73, 0x70, 0x01, 0x05]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xF0), (1, 0xF5),
                                 (2, 0x75), (2, 0xF4), (2, 0xF1),
                                 (3, 0x40), (3, 0x52), (3, 0x62), (3, 0x4A),
                                 (4, 0x71), (4, 0x74), (4, 0x72),
                                 (5, 0x60), (5, 0x00), (5, 0xF0)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x62, 0xF1, 0xF5, 0x42, 0x72, 0x50, 0x01, 0x05])
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpsllq zmm17{k2=0xA5}, [rax+64], 5 merging, per-qword mask
                dest = [900 + i for i in range(8)]
                memv = [(0x8000000000000001 + i * 0x0101010101010101) & ((1 << 64) - 1) for i in range(8)]
                k = 0xA5
                m = machine(mod, zmm={17: pack(dest)}, k={2: k}, mem={64: (64, pack(memv))})
                m.step(dec(mod, [0x62, 0xF1, 0xF5, 0x42, 0x73, 0x70, 0x01, 0x05]))
                got = shiftq(memv, 0, 5)
                want = [got[i] if (k >> i) & 1 else dest[i] for i in range(8)]
                self.assertEqual(m.zmm[17], pack(want))
                self.assertEqual(m.xmm[17], pack(want) & ((1 << 128) - 1))
                # vpsrlq ymm25{k3=5}{z}, [rcx+r8*4+32], 9 zeroing, per-qword mask
                memv = [(0x8000000000000000 + i * 999999937) & ((1 << 64) - 1) for i in range(4)]
                m = machine(mod, zmm={25: pack([1] * 4)}, k={3: 5}, regs={1: 0, 8: 0}, mem={32: (32, pack(memv))})
                m.step(dec(mod, [0x62, 0xB1, 0xB5, 0xA3, 0x73, 0x54, 0x81, 0x01, 0x09]))
                got = shiftq(memv, 1, 9)
                self.assertEqual(m.zmm[25], pack([got[i] if (5 >> i) & 1 else 0 for i in range(4)]))
                # vpsraq xmm17{k2=1}, [rax+16], 17 merging, per-qword mask, upper zeroed
                memv = [0x8000000000000000, 0x0123456789ABCDEF]
                m = machine(mod, zmm={17: pack([7, 8]) | (0xFF << 200)}, k={2: 1}, mem={16: (16, pack(memv))})
                m.step(dec(mod, [0x62, 0xF1, 0xF5, 0x02, 0x72, 0x60, 0x01, 0x11]))
                self.assertEqual(m.zmm[17], pack([shiftq(memv, 2, 17)[0], 8]))
                # vpsraq xmm31{k7=2}{z}, [rax], 255 zeroing, count >= 64 gives sign fill
                memv = [0x7FFFFFFFFFFFFFFF, 0x8000000000000001]
                m = machine(mod, zmm={31: pack([1, 1])}, k={7: 2}, mem={0: (16, pack(memv))})
                m.step(dec(mod, [0x62, 0xF1, 0x85, 0x87, 0x72, 0x20, 0xFF]))
                self.assertEqual(m.zmm[31], pack([0, (1 << 64) - 1]))
                # vpsraq zmm17{k2=0x81}, [rax+64], 63 merging, per-qword mask
                memv = [(0x8000000000000000 + i * 0x0101010101010101) & ((1 << 64) - 1) for i in range(8)]
                dest = list(range(8))
                m = machine(mod, zmm={17: pack(dest)}, k={2: 0x81}, mem={64: (64, pack(memv))})
                m.step(dec(mod, [0x62, 0xF1, 0xF5, 0x42, 0x72, 0x60, 0x01, 0x3F]))
                got = shiftq(memv, 2, 63)
                self.assertEqual(m.zmm[17], pack([got[i] if (0x81 >> i) & 1 else dest[i] for i in range(8)]))
                # vpsllq xmm17{k2=3}, [rax+16], 64 merging, count >= 64 gives zero
                memv = [0xFFFFFFFFFFFFFFFF, 1]
                m = machine(mod, zmm={17: pack([7, 8])}, k={2: 3}, mem={16: (16, pack(memv))})
                m.step(dec(mod, [0x62, 0xF1, 0xF5, 0x02, 0x73, 0x70, 0x01, 0x40]))
                self.assertEqual(m.zmm[17], 0)
if __name__ == "__main__":
    unittest.main()
