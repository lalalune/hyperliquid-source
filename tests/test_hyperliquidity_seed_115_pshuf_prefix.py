import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import decimal_scaled_u64 as cpu
import hyperliquidity_seed_115 as seed

def run(code):
    img = types.SimpleNamespace(data=code + b"\x90" * 16)
    ins = cpu.decode(img.data, 0, 0x1000)
    mach = seed.Machine.__new__(seed.Machine)
    mach.image = img; mach.regs = [0] * 16; mach.known = [(1 << 64) - 1] * 16
    mach.mem = {}; mach.xmm = [bytes(range(16))] * 16
    mach.flags = [None] * 5; mach.pc = 0; mach.notes = 0; mach.seen = set(); mach.steps = 0
    mach.two_byte(ins, ins.key, 64, (ins.rex & 4) << 1, 0x1000)
    return mach.xmm[0]

class T(unittest.TestCase):
    def test_pshuflw_pshufhw_not_swapped(self):
        # imm 0x1b reverses each group of four words.
        # F2 0F 70 = PSHUFLW: low words reversed, high qword copied.
        self.assertEqual(run(bytes.fromhex("f20f70c11b")).hex(),
                         "060704050203000108090a0b0c0d0e0f")
        # F3 0F 70 = PSHUFHW: low qword copied, high words reversed.
        self.assertEqual(run(bytes.fromhex("f30f70c11b")).hex(),
                         "00010203040506070e0f0c0d0a0b0809")
        # 66 0F 70 = PSHUFD: dword lanes reversed, and it returns
        # instead of falling through to "not modelled".
        self.assertEqual(run(bytes.fromhex("660f70c11b")).hex(),
                         "0c0d0e0f08090a0b0405060700010203")

if __name__ == "__main__":
    unittest.main()
