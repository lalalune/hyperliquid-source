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

def pack32(vals):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(vals))

def packf(vals):
    return sum(struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i) for i, v in enumerate(vals))

PS = [0.5, 1.5, 2.5, -0.4, 0.9, -0.9, 3.5, 4294967040.0,
      -1.5, 0.0, 10.2, 10.8, -0.5, 1e10, 123.0, 7.5]
F = 0xFFFFFFFF
WANT = [0, 2, 2, 0, 1, F, 4, 0xFFFFFF00, F, 0, 10, 11, 0, F, 123, 8]

class MaskedMemDestAbove15Vcvtps2udq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0x7C, 0x0A, 0x79, 0x08], "vcvtps2udq", 17, ("m", 0, None, 1, 0, False), 16, 2, 6),
                    ([0x62, 0xE1, 0x7C, 0x2A, 0x79, 0x48, 0x01], "vcvtps2udq", 17, ("m", 0, None, 1, 32, False), 32, 18, 7),
                    ([0x62, 0xE1, 0x7C, 0x4A, 0x79, 0x48, 0x01], "vcvtps2udq", 17, ("m", 0, None, 1, 64, False), 64, 34, 7),
                    ([0x62, 0x21, 0x7C, 0xAB, 0x78, 0x4C, 0x81, 0x01], "vcvttps2udq", 25, ("m", 1, 8, 4, 32, False), 32, 91, 8),
                    ([0x62, 0x61, 0x7C, 0x8F, 0x78, 0x38], "vcvttps2udq", 31, ("m", 0, None, 1, 0, False), 16, 79, 6),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0x7C, 0x4A, 0x79, 0x48, 0x01]
                bad = []
                # dest 0-15 (R'=1), m-mmmm, pp, W=1 pd, vvvv, U,
                # aaa=0 unmasked, b=1 broadcast, V'=0, L'L=11,
                # other opcode, register source
                for idx, val in [(1, 0xF1), (1, 0xE2), (2, 0x7D), (2, 0xFC),
                                 (2, 0x74), (2, 0x78), (3, 0x48), (3, 0x5A),
                                 (3, 0x42), (3, 0x6A), (4, 0x7A), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vcvtps2udq zmm17{k2=0x35A5}, [rax+64] merging
                old = [100 + i for i in range(16)]
                m = machine(mod, zmm={17: pack32(old)}, k={2: 0x35A5},
                            mem={64: (64, packf(PS))})
                m.step(dec(mod, [0x62, 0xE1, 0x7C, 0x4A, 0x79, 0x48, 0x01]))
                want = [WANT[i] if 0x35A5 >> i & 1 else old[i] for i in range(16)]
                self.assertEqual(m.zmm[17], pack32(want))
                self.assertEqual(m.xmm[17], pack32(want) & ((1 << 128) - 1))
                # vcvttps2udq ymm25{k3=5}{z}, [rcx+r8*4+32] trunc zeroing
                m = machine(mod, zmm={25: (1 << 512) - 1}, k={3: 5},
                            regs={1: 0, 8: 0}, mem={32: (32, packf(PS[:8]))})
                m.step(dec(mod, [0x62, 0x21, 0x7C, 0xAB, 0x78, 0x4C, 0x81, 0x01]))
                self.assertEqual(m.zmm[25], pack32([0, 0, 2, 0, 0, 0, 0, 0]))
                # vcvtps2udq xmm17{k2=5}, [rax] merging, upper zeroed
                m = machine(mod, zmm={17: pack32(old)}, k={2: 5},
                            mem={0: (16, packf(PS[:4]))})
                m.step(dec(mod, [0x62, 0xE1, 0x7C, 0x0A, 0x79, 0x08]))
                self.assertEqual(m.zmm[17], pack32([0, 101, 2, 103]))
                self.assertEqual(m.xmm[17], pack32([0, 101, 2, 103]))
                # vcvttps2udq xmm31{k7=0xF}{z}, [rax] truncating
                m = machine(mod, zmm={31: (1 << 512) - 1}, k={7: 0xF},
                            mem={0: (16, packf(PS[:4]))})
                m.step(dec(mod, [0x62, 0x61, 0x7C, 0x8F, 0x78, 0x38]))
                self.assertEqual(m.zmm[31], pack32([0, 1, 2, 0]))

if __name__ == "__main__":
    unittest.main()
