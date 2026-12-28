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
    return [0x62, 0xF1, 0x6D, 0x8A if z else 0x0A, 0x6A, 0xCB]
HIGH = [0x62, 0x51, 0x2D, 0x0F, 0x6A, 0xCB]
HIGH_Z = [0x62, 0x51, 0x2D, 0x8F, 0x6A, 0xCB]
MEM = [0x62, 0xF1, 0x6D, 0x0A, 0x6A, 0x08]
MEM8 = [0x62, 0xF1, 0x6D, 0x8A, 0x6A, 0x48, 0x01]
SIB = [0x62, 0xB1, 0x6D, 0x0B, 0x6A, 0x0C, 0x01]
ALIAS = [0x62, 0xF1, 0x75, 0x0A, 0x6A, 0xC9]
ALIAS_Z = [0x62, 0xF1, 0x75, 0x8A, 0x6A, 0xC9]
SRC1_D = [0x11111111, 0x22222222, 0x33333333, 0x44444444]
SRC2_D = [0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD]
RES_D = [0x33333333, 0xCCCCCCCC, 0x44444444, 0xDDDDDDDD]
OLD_D = [0xA0A0A0A0, 0xB1B1B1B1, 0xC2C2C2C2, 0xD3D3D3D3]
def pack(values, bits):
    r = 0
    for i, v in enumerate(values): r |= v << (bits * i)
    return r
def expected(mask, z):
    return pack([RES_D[i] if (mask >> i) & 1 else (0 if z else OLD_D[i])
                 for i in range(4)], 32)
class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpunpckhdq", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 16))
                self.assertEqual(dec(mod, base(z=1)).cc, 2 | 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc), (("x", 9), ("x", 11), 10 | 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 | 2 << 12))
                row = dec(mod, MEM8)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 | 2 << 12 | 1 << 15, 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc), (("m", 1, 8, 1, 0, False), 2 | 3 << 12))
                for raw in ([0x62,0xF1,0x6D,0x08,0x6A,0xCB],[0x62,0xF1,0x6D,0x88,0x6A,0xCB],
                            [0x62,0xF1,0x6D,0x1A,0x6A,0xCB],[0x62,0xF1,0x6D,0x1A,0x6A,0x08],
                            [0x62,0xF1,0x6D,0x2A,0x6A,0xCB],[0x62,0xF1,0x6D,0x4A,0x6A,0xCB],
                            [0x62,0xF1,0x6D,0x6A,0x6A,0xCB],[0x62,0xF1,0x6D,0x02,0x6A,0xCB],
                            [0x62,0xF1,0xED,0x0A,0x6A,0xCB],[0x62,0xF1,0x6C,0x0A,0x6A,0xCB],
                            [0x62,0xF1,0x6E,0x0A,0x6A,0xCB],[0x62,0xF1,0x6F,0x0A,0x6A,0xCB],
                            [0x62,0xF1,0x69,0x0A,0x6A,0xCB],[0x62,0xF0,0x6D,0x0A,0x6A,0xCB],
                            [0x62,0xF2,0x6D,0x0A,0x6A,0xCB],[0x62,0xF3,0x6D,0x0A,0x6A,0xCB],
                            [0x62,0xF5,0x6D,0x0A,0x6A,0xCB],[0x62,0xF1,0x6D,0x0A,0x62,0xCB],
                            [0x62,0xF1,0x6D,0x0A,0x61,0xCB],[0x62,0xF1,0x6D,0x0A,0x60,0xCB],
                            [0x62,0xE1,0x6D,0x0A,0x6A,0xCB],[0x62,0xB1,0x6D,0x0A,0x6A,0xCB],
                            [0x66,0x62,0xF1,0x6D,0x0A,0x6A,0xCB],[0x48,0x62,0xF1,0x6D,0x0A,0x6A,0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)
                self.assertEqual(dec(mod, [0x62,0xF1,0x65,0x0A,0x6A,0xCB]).cc & 0x0F, 3)
    def test_execute(self):
        src1 = pack(SRC1_D, 32)
        src2 = pack(SRC2_D, 32)
        old = pack(OLD_D, 32)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in range(16):
                    for z in (0, 1):
                        m = run(mod, base(z=z), {1: old, 2: src1, 3: src2}, k={2: mask})
                        self.assertEqual(m.xmm[1], expected(mask, z), (mask, z))
                m = run(mod, base(), {1: old, 2: src1, 3: src2}, k={2: 0xF5})
                self.assertEqual(m.xmm[1], expected(5, 0))
                m = run(mod, base(), {1: old, 2: src1, 3: src2}, k={2: 15})
                self.assertEqual(m.xmm[1], pack(RES_D, 32))
                m = run(mod, base(z=1), {1: old, 2: src1, 3: src2}, k={2: 10})
                self.assertEqual(m.xmm[1], pack([0, 0xCCCCCCCC, 0, 0xDDDDDDDD], 32))
                self.assertEqual(run(mod, HIGH, {9: old, 10: src1, 11: src2}, k={7: 5}).xmm[9], expected(5, 0))
                self.assertEqual(run(mod, HIGH_Z, {9: old, 10: src1, 11: src2}, k={7: 5}).xmm[9], expected(5, 1))
                m = run(mod, MEM, {1: old, 2: src1}, regs={0: 0x1000},
                        mem={0x1000: src2}, k={2: 5})
                self.assertEqual(m.xmm[1], expected(5, 0))
                m = run(mod, MEM8, {1: old, 2: src1}, regs={0: 0x1000},
                        mem={0x1010: src2}, k={2: 10})
                self.assertEqual(m.xmm[1], expected(10, 1))
                alias = pack([0x01020304, 0x05060708, 0x090A0B0C, 0x0D0E0F10], 32)
                self.assertEqual(run(mod, ALIAS, {1: alias}, k={2: 5}).xmm[1],
                                 pack([0x090A0B0C, 0x05060708, 0x0D0E0F10, 0x0D0E0F10], 32))
                self.assertEqual(run(mod, ALIAS_Z, {1: alias}, k={2: 10}).xmm[1],
                                 pack([0, 0x090A0B0C, 0, 0x0D0E0F10], 32))
                self.assertEqual(run(mod, ALIAS, {1: alias}, k={2: 0}).xmm[1], alias)
                self.assertEqual(run(mod, ALIAS_Z, {1: alias}, k={2: 0}).xmm[1], 0)
                self.assertEqual(run(mod, ALIAS, {1: alias}, k={2: 15}).xmm[1],
                                 pack([0x090A0B0C, 0x090A0B0C, 0x0D0E0F10, 0x0D0E0F10], 32))
if __name__ == "__main__":
    unittest.main()
