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
    m.regs = [0] * 16; m.xmm = [0] * 16; m.k = [0] * 8; m.zmm = [0] * 16
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (regs or {}).items(): m.regs[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for addr, (count, value) in (mem or {}).items(): m.memory.write(addr, count, value)
    return m

def pack32(vals):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(vals))

def packd(vals):
    return sum(struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i) for i, v in enumerate(vals))

class MaskedVcvtpd2udq256512Mem(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                r = dec(mod, [0x62, 0xF1, 0xFC, 0x2A, 0x79, 0x08])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vcvtpd2udq", ("x", 1), ("m", 0, None, 1, 0, False), 32, 18, 6))
                r = dec(mod, [0x62, 0xF1, 0xFC, 0xCA, 0x79, 0x48, 0x01])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vcvtpd2udq", ("x", 1), ("m", 0, None, 1, 64, False), 64, 42, 7))
                r = dec(mod, [0x62, 0x31, 0xFC, 0x2F, 0x78, 0x4C, 0x81, 0x01])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vcvttpd2udq", ("x", 9), ("m", 1, 8, 4, 32, False), 32, 87, 8))
                r = dec(mod, [0x62, 0x71, 0xFC, 0x49, 0x78, 0x78, 0xFF])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vcvttpd2udq", ("x", 15), ("m", 0, None, 1, -64, False), 64, 97, 7))
                base = [0x62, 0xF1, 0xFC, 0x2A, 0x79, 0x08]
                bad = []
                for idx, val in [(1, 0xE1), (1, 0xF2), (2, 0x7C), (2, 0xFD), (2, 0xFE),
                                 (2, 0xF4), (2, 0xF8), (3, 0x28), (3, 0x68), (3, 0x0A),
                                 (3, 0x3A), (3, 0x22), (4, 0x7A), (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vcvtpd2udq xmm1{k2}, [rax]; mask 0101 merging, bits above 127 zeroed
                src = [0.5, 1.5, 2.5, -1.5]
                old = [0xA0000000 + i for i in range(4)]
                m = machine(mod, k={2: 0x5}, zmm={1: pack32(old) | (0xFF << 128)},
                            mem={0: (32, packd(src))})
                m.step(dec(mod, [0x62, 0xF1, 0xFC, 0x2A, 0x79, 0x08]))
                exp = [0, old[1], 2, old[3]]
                self.assertEqual(m.zmm[1], pack32(exp))
                self.assertEqual(m.xmm[1], pack32(exp))
                # zeroing vcvtpd2udq ymm1{k2}{z}, [rax+64]; mask 0x81, bits above 255 zeroed
                src8 = [1.5] + [9.0] * 6 + [4294967295.5]
                m = machine(mod, k={2: 0x81}, zmm={1: pack32([0xB0000000 + i for i in range(8)]) | (0xFF << 256)},
                            mem={64: (64, packd(src8))})
                m.step(dec(mod, [0x62, 0xF1, 0xFC, 0xCA, 0x79, 0x48, 0x01]))
                exp = [2] + [0] * 6 + [0xFFFFFFFF]
                self.assertEqual(m.zmm[1], pack32(exp))
                self.assertEqual(m.xmm[1], pack32(exp) & ((1 << 128) - 1))
                # vcvttpd2udq xmm9{k7}, [rcx+r8*4+32]; mask 1111 truncating, SIB + scaled disp8
                src = [0.9, 1.9, -0.9, 4294967295.0]
                m = machine(mod, k={7: 0xF}, regs={1: 0, 8: 0},
                            zmm={9: pack32(old) | (0xFF << 128)}, mem={32: (32, packd(src))})
                m.step(dec(mod, [0x62, 0x31, 0xFC, 0x2F, 0x78, 0x4C, 0x81, 0x01]))
                exp = [0, 1, 0, 0xFFFFFFFF]
                self.assertEqual(m.zmm[9], pack32(exp))
                self.assertEqual(m.xmm[9], pack32(exp))

if __name__ == "__main__":
    unittest.main()
