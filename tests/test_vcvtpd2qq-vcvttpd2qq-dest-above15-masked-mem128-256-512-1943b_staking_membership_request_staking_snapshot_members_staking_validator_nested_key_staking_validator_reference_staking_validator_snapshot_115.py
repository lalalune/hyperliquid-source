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
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, k=None, zmm=None, mem=None, regs=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8; m.zmm = [0] * 32
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (regs or {}).items(): m.regs[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for addr, (count, value) in (mem or {}).items(): m.memory.write(addr, count, value)
    return m

def pack64(vals):
    return sum((v & 0xFFFFFFFFFFFFFFFF) << (64 * i) for i, v in enumerate(vals))

def packd(vals):
    return sum(struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i) for i, v in enumerate(vals))

class DestAbove15MaskedVcvtpd2qq128256512Mem(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE1, 0xFD, 0x0A, 0x7B, 0x08], "vcvtpd2qq", 17, ("m", 0, None, 1, 0, False), 16, 2, 6),
                    ([0x62, 0xE1, 0xFD, 0x2A, 0x7B, 0x08], "vcvtpd2qq", 17, ("m", 0, None, 1, 0, False), 32, 18, 6),
                    ([0x62, 0xE1, 0xFD, 0xCA, 0x7B, 0x48, 0x01], "vcvtpd2qq", 17, ("m", 0, None, 1, 64, False), 64, 42, 7),
                    ([0x62, 0x21, 0xFD, 0x2B, 0x7A, 0x4C, 0x81, 0x01], "vcvttpd2qq", 25, ("m", 1, 8, 4, 32, False), 32, 83, 8),
                    ([0x62, 0x61, 0xFD, 0x8F, 0x7B, 0x48, 0xFF], "vcvtpd2qq", 25, ("m", 0, None, 1, -16, False), 16, 15, 7),
                    ([0x62, 0x61, 0xFD, 0x49, 0x7A, 0x08], "vcvttpd2qq", 25, ("m", 0, None, 1, 0, False), 64, 97, 6),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE1, 0xFD, 0x2A, 0x7B, 0x08]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (2, 0x7D), (2, 0xFC), (2, 0xFE),
                                 (2, 0xF5), (2, 0xF9), (3, 0x28), (3, 0x68), (3, 0x6A),
                                 (3, 0x3A), (3, 0x22), (4, 0x7C), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                old = [0xA000000000000000 + i for i in range(8)]
                # vcvtpd2qq xmm17{k2}, [rax] EVEX.128; mask 10 merging, above 127 zeroed
                m = machine(mod, k={2: 0x2}, zmm={17: pack64(old)},
                            mem={0: (16, packd([0.5, 1.5]))})
                m.step(dec(mod, [0x62, 0xE1, 0xFD, 0x0A, 0x7B, 0x08]))
                self.assertEqual(m.zmm[17], pack64([old[0], 2]))
                self.assertEqual(m.xmm[17], pack64([old[0], 2]))
                # vcvttpd2qq ymm17{k2}, [rax] EVEX.256; mask 0101 trunc merging, above 255 zeroed
                m = machine(mod, k={2: 0x5}, zmm={17: pack64(old)},
                            mem={0: (32, packd([0.9, 1.9, -0.9, -9223372036854775808.0]))})
                m.step(dec(mod, [0x62, 0xE1, 0xFD, 0x2A, 0x7A, 0x08]))
                self.assertEqual(m.zmm[17], pack64([0, old[1], 0, old[3]]))
                # vcvtpd2qq zmm17{k2}{z}, [rax+64] EVEX.512; mask 0xA5 zeroing
                src8 = [0.5, 1.5, 2.5, -1.5, 9223372036854775808.0, float("inf"), -0.4, 7.9]
                m = machine(mod, k={2: 0xA5}, zmm={17: pack64(old) | (0xFF << 256)},
                            mem={64: (64, packd(src8))})
                m.step(dec(mod, [0x62, 0xE1, 0xFD, 0xCA, 0x7B, 0x48, 0x01]))
                exp = [0, 0, 2, 0, 0, 0x8000000000000000, 0, 8]
                self.assertEqual(m.zmm[17], pack64(exp))
                self.assertEqual(m.xmm[17], pack64(exp) & ((1 << 128) - 1))
                # vcvttpd2qq ymm25{k3}, [rcx+r8*4+32]; mask 1111 trunc, SIB + scaled disp8
                m = machine(mod, k={3: 0xF}, regs={1: 0, 8: 0},
                            zmm={25: pack64(old)}, mem={32: (32, packd([0.9, 1.9, float('nan'), -9223372036854775808.0]))})
                m.step(dec(mod, [0x62, 0x21, 0xFD, 0x2B, 0x7A, 0x4C, 0x81, 0x01]))
                self.assertEqual(m.zmm[25], pack64([0, 1, 0x8000000000000000, 0x8000000000000000]))
                # vcvtpd2qq xmm25{k7}{z}, [rax-16] EVEX.128 zeroing; mask 10
                m = machine(mod, k={7: 0x2}, regs={0: 16}, zmm={25: pack64(old)},
                            mem={0: (16, packd([0.5, 1.5]))})
                m.step(dec(mod, [0x62, 0x61, 0xFD, 0x8F, 0x7B, 0x48, 0xFF]))
                self.assertEqual(m.zmm[25], pack64([0, 2]))

if __name__ == "__main__":
    unittest.main()
