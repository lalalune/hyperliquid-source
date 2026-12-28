import pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
MODS = (staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115,)

class FakeMemory:
    def __init__(self):
        self.mem = {}
    def write(self, addr, count, value):
        for i in range(count):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0)
                                    for i in range(count)), "little")
    def bytes_at(self, addr, count):
        return bytes(self.mem.get(addr + i, 0) for i in range(count))


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, xmm, regs=None, mem=None, k=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.k = [0xFF] * 8
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (k or {}).items():
        machine.k[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine

def base(z=0):
    return [0x62, 0xF1, 0xFD, 0x8A if z else 0x0A, 0x7B, 0xCA]
HIGH = [0x62, 0x51, 0xFD, 0x0F, 0x7B, 0xCB]
HIGH_Z = [0x62, 0x51, 0xFD, 0x8F, 0x7B, 0xCB]
MEM = [0x62, 0xF1, 0xFD, 0x0A, 0x7B, 0x08]
MEM16 = [0x62, 0xF1, 0xFD, 0x8A, 0x7B, 0x48, 0x01]
SIB = [0x62, 0xB1, 0xFD, 0x0B, 0x7B, 0x0C, 0x01]
ALIAS = [0x62, 0xF1, 0xFD, 0x0A, 0x7B, 0xC9]
ALIAS_Z = [0x62, 0xF1, 0xFD, 0x8A, 0x7B, 0xC9]
SRC_D = [0x4008000000000000, 0x41EFFFFFFFE00000]
CVT_D = [3, 0xFFFFFFFF]
OLD_D = [0xA0A0A0A0B1B1B1B1, 0xC2C2C2C2D3D3D3D3]
def pack(values, bits):
    r = 0
    for i, v in enumerate(values): r |= v << (bits * i)
    return r
def expected(mask, z):
    return pack([CVT_D[i] if (mask >> i) & 1 else (0 if z else OLD_D[i])
                 for i in range(2)], 64)
class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vcvtpd2qq", ("x", 1), ("x", 2), 2 << 12, 6, 16))
                self.assertEqual(dec(mod, base(z=1)).cc, 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc), (("x", 9), ("x", 11), 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 << 12 | 1 << 15, 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc), (("m", 1, 8, 1, 0, False), 3 << 12))
                for raw in ([0x62,0xF1,0xFD,0x08,0x7B,0xCA],[0x62,0xF1,0xFD,0x88,0x7B,0xCA],
                            [0x62,0xF1,0xFD,0x1A,0x7B,0xCA],[0x62,0xF1,0xFD,0x1A,0x7B,0x08],
                            [0x62,0xF1,0xFD,0x2A,0x7B,0xCA],[0x62,0xF1,0xFD,0x4A,0x7B,0xCA],
                            [0x62,0xF1,0xFD,0x6A,0x7B,0xCA],[0x62,0xF1,0xFD,0x02,0x7B,0xCA],
                            [0x62,0xF1,0x7D,0x0A,0x7B,0xCA],[0x62,0xF1,0xFC,0x0A,0x7B,0xCA],
                            [0x62,0xF1,0xFE,0x0A,0x7B,0xCA],[0x62,0xF1,0xFF,0x0A,0x7B,0xCA],
                            [0x62,0xF1,0xF5,0x0A,0x7B,0xCA],[0x62,0xF1,0xF9,0x0A,0x7B,0xCA],
                            [0x62,0xF0,0xFD,0x0A,0x7B,0xCA],[0x62,0xF2,0xFD,0x0A,0x7B,0xCA],
                            [0x62,0xF3,0xFD,0x0A,0x7B,0xCA],[0x62,0xF1,0xFD,0x0A,0x78,0xCA],
                            [0x62,0xF1,0xFD,0x0A,0x79,0xCA],[0x62,0xF1,0xFD,0x0A,0x7A,0xCA],
                            [0x62,0xE1,0xFD,0x0A,0x7B,0xCA],[0x62,0xB1,0xFD,0x0A,0x7B,0xCB],
                            [0x62,0xF5,0xFD,0x0A,0x7B,0xCA],
                            [0x66,0x62,0xF1,0xFD,0x0A,0x7B,0xCA],[0x48,0x62,0xF1,0xFD,0x0A,0x7B,0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)
    def test_execute(self):
        src = pack(SRC_D, 64); old = pack(OLD_D, 64)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in range(16):
                    for z in (0, 1):
                        m = run(mod, base(z=z), {1: old, 2: src}, k={2: mask})
                        self.assertEqual(m.xmm[1], expected(mask, z), (mask, z))
                m = run(mod, base(), {1: old, 2: src}, k={2: 3})
                self.assertEqual(m.xmm[1], 0x00000000FFFFFFFF0000000000000003)
                m = run(mod, base(z=1), {1: old, 2: src}, k={2: 1})
                self.assertEqual(m.xmm[1], 3)
                indef = 0x8000000000000000
                for pair, want in (((0x3FE0000000000000,0x3FF8000000000000),[0,2]),
                        ((0x4004000000000000,0x400C000000000000),[2,4]),
                        ((0xBFD999999999999A,0xBFE3333333333333),[0,0xFFFFFFFFFFFFFFFF]),
                        ((0xBFE0000000000000,0xBFF8000000000000),[0,0xFFFFFFFFFFFFFFFE]),
                        ((0x7FF8000000000000,0x7FF0000000000000),[indef,indef]),
                        ((0xFFF0000000000000,0x43E0000000000000),[indef,indef]),
                        ((0x43DFFFFFFFFFFFFF,0xC3E0000000000000),
                         [0x7FFFFFFFFFFFFC00,0x8000000000000000]),
                        ((0x40FE240000000000,0xC170000010000000),[123456,0xFFFFFFFFFEFFFFFF]),
                        ((0x8000000000000000,0xC330000000000000),
                         [0,0xFFF0000000000000])):
                    m = run(mod, base(), {1: old, 2: pack(pair, 64)}, k={2: 3})
                    self.assertEqual(m.xmm[1], pack(want, 64), pair)
                self.assertEqual(run(mod, HIGH, {9: old, 11: src}, k={7: 2}).xmm[9], expected(2,0))
                self.assertEqual(run(mod, HIGH_Z, {9: old, 11: src}, k={7: 2}).xmm[9], expected(2,1))
                m = run(mod, MEM, {1: old}, regs={0: 0x1000}, mem={0x1000: src}, k={2: 1})
                self.assertEqual(m.xmm[1], expected(1, 0))
                memsrc = pack([0x401C000000000000, 0x4022000000000000], 64)
                m = run(mod, MEM, {1: old}, regs={0: 0x1000}, mem={0x1000: memsrc}, k={2: 1})
                self.assertEqual(m.xmm[1], pack([7, OLD_D[1]], 64))
                alias = pack([0x4000000000000000, 0x4014000000000000], 64)
                self.assertEqual(run(mod, ALIAS, {1: alias}, k={2: 1}).xmm[1],
                                 pack([2,0x4014000000000000],64))
                self.assertEqual(run(mod, ALIAS_Z, {1: alias}, k={2: 2}).xmm[1],
                                 pack([0,5],64))
                self.assertEqual(run(mod, ALIAS, {1: alias}, k={2: 0}).xmm[1], alias)
                self.assertEqual(run(mod, ALIAS_Z, {1: alias}, k={2: 0}).xmm[1], 0)
if __name__ == "__main__":
    unittest.main()
