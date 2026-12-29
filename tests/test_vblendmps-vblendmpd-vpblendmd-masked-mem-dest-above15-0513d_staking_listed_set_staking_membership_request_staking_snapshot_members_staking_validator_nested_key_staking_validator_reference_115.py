import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_listed_set115  # noqa: E402
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
MODULES = [staking_listed_set115, staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115]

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

SRC_D = [0xA0000000 + i for i in range(16)]
MEM_D = [0xB0000000 + i for i in range(16)]
OLD_D = [0xDEAD0000 + i for i in range(16)]
SRC_Q = [0xA000000000000000 + i for i in range(8)]
MEM_Q = [0xB000000000000000 + i for i in range(8)]
OLD_Q = [0xDEAD000000000000 + i for i in range(8)]

def pack(vals, bits):
    return sum(v << (bits * i) for i, v in enumerate(vals))

def blend_d(mask, lanes, src=SRC_D):
    return pack([MEM_D[i] if (mask >> i) & 1 else src[i] for i in range(lanes)], 32)

def blend_q(mask, lanes, src=SRC_Q):
    return pack([MEM_Q[i] if (mask >> i) & 1 else src[i] for i in range(lanes)], 64)

class MaskedMemDestAbove15VblendmpsVblendmpdVpblendmd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x6D, 0x02, 0x65, 0x48, 0x04], "vblendmps", 17, ("m", 0, None, 1, 64, False), 16, 4610, 7),
                    ([0x62, 0x22, 0xAD, 0x23, 0x65, 0x4C, 0x81, 0x02], "vblendmpd", 25, ("m", 1, 8, 4, 64, False), 32, 6739, 8),
                    ([0x62, 0x62, 0x0D, 0x47, 0x64, 0x38], "vpblendmd", 31, ("m", 0, None, 1, 0, False), 64, 7847, 6),
                    ([0x62, 0xE2, 0x7D, 0x09, 0x65, 0x00], "vblendmps", 16, ("m", 0, None, 1, 0, False), 16, 1, 6),
                    ([0x62, 0xE2, 0xF5, 0x22, 0x65, 0x48, 0x01], "vblendmpd", 17, ("m", 0, None, 1, 32, False), 32, 4434, 7),
                    ([0x62, 0xE2, 0x6D, 0x42, 0x64, 0x48, 0x01], "vpblendmd", 17, ("m", 0, None, 1, 64, False), 64, 4770, 7),
                    ([0x62, 0xE2, 0xED, 0x42, 0x65, 0x48, 0x01], "vblendmpd", 17, ("m", 0, None, 1, 64, False), 64, 4706, 7),
                    ([0x62, 0xE2, 0x6D, 0x42, 0x65, 0x48, 0x01], "vblendmps", 17, ("m", 0, None, 1, 64, False), 64, 4642, 7),
                    ([0x62, 0xE2, 0x6D, 0x02, 0x64, 0x48, 0x04], "vpblendmd", 17, ("m", 0, None, 1, 64, False), 16, 4738, 7),
                    ([0x62, 0xE2, 0x6D, 0x22, 0x64, 0x48, 0x01], "vpblendmd", 17, ("m", 0, None, 1, 32, False), 32, 4754, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0x6D, 0x02, 0x65, 0x48, 0x04]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE1), (1, 0xE0), (1, 0xE3),
                                 (2, 0x6C), (2, 0x6E), (2, 0x6F), (2, 0x69),
                                 (3, 0x00), (3, 0x82), (3, 0x12), (3, 0x62),
                                 (4, 0x66), (4, 0x58), (4, 0x5E),
                                 (5, 0xC8), (5, 0xF8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                # vpblendmd with W=1 is vpblendmq, a separate variant
                bad.append([0x62, 0xE2, 0xED, 0x42, 0x64, 0x48, 0x01])
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vblendmps xmm17{k2=5}, xmm18, [rax+64]: selector picks mem/src1, old dest ignored, upper zeroed
                m = machine(mod, zmm={17: pack(OLD_D[:4], 32) | (0xFF << 200), 18: pack(SRC_D[:4], 32)}, k={2: 5}, mem={64: (16, pack(MEM_D[:4], 32))})
                m.step(dec(mod, [0x62, 0xE2, 0x6D, 0x02, 0x65, 0x48, 0x04]))
                self.assertEqual(m.zmm[17], blend_d(5, 4))
                self.assertEqual(m.xmm[17], blend_d(5, 4))
                # vblendmpd ymm25{k3=0xA}, ymm26, [rcx+r8*4+64] qword selector via SIB
                m = machine(mod, zmm={25: pack(OLD_Q[:4], 64), 26: pack(SRC_Q[:4], 64)}, k={3: 0xA}, regs={1: 0, 8: 0}, mem={64: (32, pack(MEM_Q[:4], 64))})
                m.step(dec(mod, [0x62, 0x22, 0xAD, 0x23, 0x65, 0x4C, 0x81, 0x02]))
                self.assertEqual(m.zmm[25], blend_q(0xA, 4))
                # vpblendmd zmm31{k7=0x8001}, zmm30, [rax]
                m = machine(mod, zmm={31: pack(OLD_D, 32), 30: pack(SRC_D, 32)}, k={7: 0x8001}, mem={0: (64, pack(MEM_D, 32))})
                m.step(dec(mod, [0x62, 0x62, 0x0D, 0x47, 0x64, 0x38]))
                self.assertEqual(m.zmm[31], blend_d(0x8001, 16))
                # vpblendmd zmm17{k2=0xA5A5}, zmm18, [rax+64]
                m = machine(mod, zmm={17: pack(OLD_D, 32), 18: pack(SRC_D, 32)}, k={2: 0xA5A5}, mem={64: (64, pack(MEM_D, 32))})
                m.step(dec(mod, [0x62, 0xE2, 0x6D, 0x42, 0x64, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], blend_d(0xA5A5, 16))
                # vblendmpd ymm17{k2=0xA}, ymm17, [rax+32], first source equals destination
                m = machine(mod, zmm={17: pack(SRC_Q[:4], 64)}, k={2: 0xA}, mem={32: (32, pack(MEM_Q[:4], 64))})
                m.step(dec(mod, [0x62, 0xE2, 0xF5, 0x22, 0x65, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], blend_q(0xA, 4))
                # vblendmps xmm16{k1=0xF}, xmm0, [rax], selector all ones, first source below 16
                m = machine(mod, zmm={16: pack(OLD_D[:4], 32), 0: pack(SRC_D[:4], 32)}, k={1: 0xF}, mem={0: (16, pack(MEM_D[:4], 32))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x09, 0x65, 0x00]))
                self.assertEqual(m.zmm[16], blend_d(0xF, 4))
                # selector register value zero: every lane takes the first source, old dest ignored
                m = machine(mod, zmm={16: pack(OLD_D[:4], 32), 0: pack(SRC_D[:4], 32)}, k={1: 0}, mem={0: (16, pack(MEM_D[:4], 32))})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x09, 0x65, 0x00]))
                self.assertEqual(m.zmm[16], pack(SRC_D[:4], 32))
                # vblendmpd zmm17{k2=0x5A}, zmm18, [rax+64] qword selector at 512
                m = machine(mod, zmm={17: pack(OLD_Q, 64), 18: pack(SRC_Q, 64)}, k={2: 0x5A}, mem={64: (64, pack(MEM_Q, 64))})
                m.step(dec(mod, [0x62, 0xE2, 0xED, 0x42, 0x65, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], blend_q(0x5A, 8))
                # vblendmps zmm17{k2=0xA5A5}, zmm18, [rax+64] dword selector at 512
                m = machine(mod, zmm={17: pack(OLD_D, 32), 18: pack(SRC_D, 32)}, k={2: 0xA5A5}, mem={64: (64, pack(MEM_D, 32))})
                m.step(dec(mod, [0x62, 0xE2, 0x6D, 0x42, 0x65, 0x48, 0x01]))
                self.assertEqual(m.zmm[17], blend_d(0xA5A5, 16))
if __name__ == "__main__":
    unittest.main()
