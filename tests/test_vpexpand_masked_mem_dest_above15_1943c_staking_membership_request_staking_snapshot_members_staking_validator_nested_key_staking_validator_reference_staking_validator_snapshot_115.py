import sys, unittest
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
    data = bytes(raw).ljust(16, b"\x90")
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

def pack(elems, bits):
    return sum(e << (bits * i) for i, e in enumerate(elems))

class MaskedMemExpandDestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x7D, 0x0A, 0x89, 0x08], ("vpexpandd", ("x", 17), ("m", 0, None, 1, 0, False), 16, 2, 6)),
                    ([0x62, 0xE2, 0xFD, 0x8B, 0x89, 0x48, 0x02], ("vpexpandq", ("x", 17), ("m", 0, None, 1, 16, False), 16, 75, 7)),
                    ([0x62, 0xE2, 0x7D, 0x2A, 0x89, 0x08], ("vpexpandd", ("x", 17), ("m", 0, None, 1, 0, False), 32, 18, 6)),
                    ([0x62, 0x62, 0xFD, 0xAB, 0x89, 0x48, 0x08], ("vpexpandq", ("x", 25), ("m", 0, None, 1, 64, False), 32, 91, 7)),
                    ([0x62, 0xA2, 0x7D, 0x4A, 0x89, 0x4C, 0x81, 0x04], ("vpexpandd", ("x", 17), ("m", 1, 8, 4, 16, False), 64, 34, 8)),
                    ([0x62, 0x62, 0xFD, 0x49, 0x89, 0x08], ("vpexpandq", ("x", 25), ("m", 0, None, 1, 0, False), 64, 97, 6)),
                ]
                for raw, want in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), want)
                base = [0x62, 0xE2, 0x7D, 0x0A, 0x89, 0x08]
                bad = []
                # R'=1 dest 0-15, m-mmmm, reserved, pp, vvvv, U,
                # aaa=0, V'=0, b=1, L'L=11, vcompress/int opcode,
                # register source
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE6), (2, 0x7C),
                                 (2, 0x75), (2, 0x79), (3, 0x08), (3, 0x02),
                                 (3, 0x1A), (3, 0x6A), (4, 0x8A), (4, 0x8B), (4, 0x88),
                                 (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vpexpandd xmm17{k2}, [rax] merging, k2=0101, packed src
                m = machine(mod, zmm={17: pack([0xA000, 0xA001, 0xA002, 0xA003], 32)},
                            k={2: 5}, mem={0: (8, pack([10, 11], 32))})
                m.zmm[17] = (1 << 512) - 1
                m.xmm[17] = pack([0xA000, 0xA001, 0xA002, 0xA003], 32)
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x0A, 0x89, 0x08]))
                self.assertEqual(m.xmm[17], pack([10, 0xA001, 11, 0xA003], 32))
                self.assertEqual(m.zmm[17], m.xmm[17])
                # vpexpandq xmm17{k3}{z}, [rax+16], k3=10
                m = machine(mod, zmm={17: pack([0xA0, 0xA1], 64)}, k={3: 2},
                            mem={16: (8, 100)})
                m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x8B, 0x89, 0x48, 0x02]))
                self.assertEqual(m.xmm[17], pack([0, 100], 64))
                # vpexpandq ymm25{k3}{z}, [rax+64], k3=10, upper zeroed
                m = machine(mod, zmm={25: pack([0xB0, 0xB1, 0xB2, 0xB3], 64)},
                            k={3: 2}, mem={64: (8, 777)})
                m.step(dec(mod, [0x62, 0x62, 0xFD, 0xAB, 0x89, 0x48, 0x08]))
                self.assertEqual(m.zmm[25], pack([0, 777, 0, 0], 64))
                self.assertEqual(m.xmm[25], pack([0, 777], 64))
                # vpexpandd zmm17{k2}, [rcx+r8*4+16] merging, k2=0x35
                old = [0xC000 + i for i in range(16)]
                want = list(old)
                for lane, v in [(0, 1004), (2, 1005), (4, 1006), (5, 1007)]:
                    want[lane] = v
                m = machine(mod, zmm={17: pack(old, 32)}, k={2: 0x35},
                            regs={1: 0, 8: 0},
                            mem={16: (16, pack([1004, 1005, 1006, 1007], 32))})
                m.step(dec(mod, [0x62, 0xA2, 0x7D, 0x4A, 0x89, 0x4C, 0x81, 0x04]))
                self.assertEqual(m.zmm[17], pack(want, 32))
                # vpexpandd ymm17{k2}, [rax] merging, bits above 255 zeroed
                m = machine(mod, k={2: 5}, mem={0: (8, pack([10, 11], 32))})
                m.zmm[17] = (1 << 512) - 1; m.xmm[17] = (1 << 128) - 1
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x2A, 0x89, 0x08]))
                self.assertEqual(m.zmm[17], pack([10, 0xFFFFFFFF, 11] + [0xFFFFFFFF] * 5, 32))
                # vpexpandq zmm25{k1}, [rax] merging, k1=10101010
                old64 = [0xD0 + i for i in range(8)]
                want64 = list(old64)
                for lane, v in [(1, 200), (3, 201), (5, 202), (7, 203)]:
                    want64[lane] = v
                m = machine(mod, zmm={25: pack(old64, 64)}, k={1: 0xAA},
                            mem={0: (32, pack([200, 201, 202, 203], 64))})
                m.step(dec(mod, [0x62, 0x62, 0xFD, 0x49, 0x89, 0x08]))
                self.assertEqual(m.zmm[25], pack(want64, 64))

if __name__ == "__main__":
    unittest.main()
