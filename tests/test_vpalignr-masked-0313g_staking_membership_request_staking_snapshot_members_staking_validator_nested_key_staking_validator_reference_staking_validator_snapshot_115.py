import pathlib, sys, unittest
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

def base(z=0, imm=5):
    return [0x62, 0xF3, 0x65, 0x8A if z else 0x0A, 0x0F, 0xCC, imm]
HIGH = [0x62, 0x53, 0x25, 0x0F, 0x0F, 0xCC, 0x05]
HIGH_Z = [0x62, 0x53, 0x25, 0x8F, 0x0F, 0xCC, 0x05]
MEM = [0x62, 0xF3, 0x65, 0x0A, 0x0F, 0x08, 0x05]
MEM16 = [0x62, 0xF3, 0x65, 0x8A, 0x0F, 0x48, 0x01, 0x05]
SIB = [0x62, 0xB3, 0x65, 0x0B, 0x0F, 0x0C, 0x01, 0x05]
ALIAS1 = [0x62, 0xF3, 0x65, 0x0A, 0x0F, 0xDC, 0x05]
ALIAS2 = [0x62, 0xF3, 0x65, 0x0A, 0x0F, 0xE4, 0x05]
W1 = [0x62, 0xF3, 0xE5, 0x0A, 0x0F, 0xCC, 0x05]
SRC1 = 0x1F1E1D1C1B1A19181716151413121110
SRC2 = 0x0F0E0D0C0B0A09080706050403020100
OLD = 0xCFCECDCCCBCAC9C8C7C6C5C4C3C2C1C0
FULL = 0x14131211100F0E0D0C0B0A0908070605
MERG5A = 0xCF13CD1110CA0EC8C70BC50908C206C0
ZERO5A = 0x0013001110000E00000B000908000600
ALIAS1_MERG = 0x1F131D11101A0E18170B150908120610
ALIAS2_MERG = 0x0F130D11100A0E08070B050908020600
def expected(mask, z):
    r = 0
    for i in range(16):
        b = (FULL >> (8 * i)) & 0xFF if (mask >> i) & 1 else (0 if z else (OLD >> (8 * i)) & 0xFF)
        r |= b << (8 * i)
    return r
class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpalignr", ("x", 1), ("x", 4), 3 | 5 << 4 | 2 << 12, 7, 16))
                self.assertEqual(dec(mod, base(z=1)).cc, 3 | 5 << 4 | 2 << 12 | 1 << 15)
                self.assertEqual(dec(mod, base(imm=0xFF)).cc, 3 | 0xFF << 4 | 2 << 12)
                self.assertEqual(dec(mod, W1).cc, 3 | 5 << 4 | 2 << 12)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc), (("x", 9), ("x", 12), 11 | 5 << 4 | 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 3 | 5 << 4 | 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 3 | 5 << 4 | 2 << 12 | 1 << 15, 8))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 1, 8, 1, 0, False), 3 | 5 << 4 | 3 << 12, 8))
                for raw in ([0x62,0xF3,0x65,0x08,0x0F,0xCC,0x05],[0x62,0xF3,0x65,0x88,0x0F,0xCC,0x05],
                            [0x62,0xF3,0x65,0x1A,0x0F,0xCC,0x05],[0x62,0xF3,0x65,0x1A,0x0F,0x08,0x05],
                            [0x62,0xF3,0x65,0x2A,0x0F,0xCC,0x05],[0x62,0xF3,0x65,0x4A,0x0F,0xCC,0x05],
                            [0x62,0xF3,0x65,0x6A,0x0F,0xCC,0x05],[0x62,0xF3,0x65,0x02,0x0F,0xCC,0x05],
                            [0x62,0xF3,0x64,0x0A,0x0F,0xCC,0x05],[0x62,0xF3,0x66,0x0A,0x0F,0xCC,0x05],
                            [0x62,0xF3,0x67,0x0A,0x0F,0xCC,0x05],[0x62,0xF3,0x61,0x0A,0x0F,0xCC,0x05],
                            [0x62,0xF0,0x65,0x0A,0x0F,0xCC,0x05],[0x62,0xF1,0x65,0x0A,0x0F,0xCC,0x05],
                            [0x62,0xF2,0x65,0x0A,0x0F,0xCC,0x05],[0x62,0xF3,0x65,0x0A,0x0E,0xCC,0x05],
                            [0x62,0xF3,0x65,0x0A,0x10,0xCC,0x05],[0x62,0xE3,0x65,0x0A,0x0F,0xCC,0x05],
                            [0x62,0xB3,0x65,0x0A,0x0F,0xCC,0x05],[0x62,0xF7,0x65,0x0A,0x0F,0xCC,0x05],
                            [0x66,0x62,0xF3,0x65,0x0A,0x0F,0xCC,0x05],[0x48,0x62,0xF3,0x65,0x0A,0x0F,0xCC,0x05]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)
    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 0xFFFF, 0x5A5A, 0xA5A5, 0x00FF, 0xFF00, 0x8001, 0x1234):
                    for z in (0, 1):
                        m = run(mod, base(z=z), {1: OLD, 3: SRC1, 4: SRC2}, k={2: mask})
                        self.assertEqual(m.xmm[1], expected(mask, z), (mask, z))
                self.assertEqual(run(mod, base(), {1: OLD, 3: SRC1, 4: SRC2}, k={2: 0x5A5A}).xmm[1], MERG5A)
                self.assertEqual(run(mod, base(z=1), {1: OLD, 3: SRC1, 4: SRC2}, k={2: 0x5A5A}).xmm[1], ZERO5A)
                self.assertEqual(run(mod, W1, {1: OLD, 3: SRC1, 4: SRC2}, k={2: 0xFFFF}).xmm[1], FULL)
                for imm, want in ((0, SRC2), (1, 0x100F0E0D0C0B0A090807060504030201),
                        (15, 0x1E1D1C1B1A191817161514131211100F), (16, SRC1),
                        (17, 0x001F1E1D1C1B1A191817161514131211), (31, 0x1F),
                        (32, 0), (255, 0)):
                    m = run(mod, base(imm=imm), {1: OLD, 3: SRC1, 4: SRC2}, k={2: 0xFFFF})
                    self.assertEqual(m.xmm[1], want, imm)
                self.assertEqual(run(mod, HIGH, {9: OLD, 11: SRC1, 12: SRC2}, k={7: 0x5A5A}).xmm[9], MERG5A)
                self.assertEqual(run(mod, HIGH_Z, {9: OLD, 11: SRC1, 12: SRC2}, k={7: 0x5A5A}).xmm[9], ZERO5A)
                m = run(mod, MEM, {1: OLD, 3: SRC1}, regs={0: 0x1000}, mem={0x1000: SRC2}, k={2: 0x5A5A})
                self.assertEqual(m.xmm[1], MERG5A)
                self.assertEqual(run(mod, ALIAS1, {3: SRC1, 4: SRC2}, k={2: 0x5A5A}).xmm[3], ALIAS1_MERG)
                self.assertEqual(run(mod, ALIAS2, {3: SRC1, 4: SRC2}, k={2: 0x5A5A}).xmm[4], ALIAS2_MERG)
                self.assertEqual(run(mod, ALIAS1, {3: SRC1, 4: SRC2}, k={2: 0}).xmm[3], SRC1)
                m = run(mod, [0x62,0xF3,0x65,0x8A,0x0F,0xDC,0x05], {3: SRC1, 4: SRC2}, k={2: 0})
                self.assertEqual(m.xmm[3], 0)
if __name__ == "__main__":
    unittest.main()
