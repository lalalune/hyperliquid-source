import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import decimal_scaled_u64 as cpu

def run(code):
    img = types.SimpleNamespace(data=code + b"\x90" * 16)
    ins = cpu.decode(img.data, 0, 0x1000)
    mach = cpu.Machine.__new__(cpu.Machine)
    mach.image = img; mach.regs = [0] * 16; mach.known = [(1 << 64) - 1] * 16
    mach.mem = {}; mach.xmm = [bytes(range(16))] * 16
    mach.flags = [None] * 5; mach.pc = 0; mach.notes = 0; mach.seen = set(); mach.steps = 0
    mach.two_byte(ins, ins.key, 64, (ins.rex & 4) << 1, 0x1000)
    return mach

class T(unittest.TestCase):
    def test_f2_f3_movaps_xorps_are_ud(self):
        # F2/F3 0F 57 (XORPS/XORPD) and F2/F3 0F 28/29
        # (MOVAPS/MOVAPD) are #UD on hardware; the interpreter
        # must refuse them instead of executing the bare/66 form.
        for raw in ("f20f57c0", "f30f57c0", "f20f28c1", "f30f28c1",
                    "f20f29c1", "f30f29c1"):
            with self.assertRaises(Exception, msg=raw):
                run(bytes.fromhex(raw))
        # Bare/66 forms still execute.
        self.assertEqual(run(bytes.fromhex("660f57c0")).xmm[0], bytes(16))
        self.assertEqual(run(bytes.fromhex("0f28c1")).xmm[0], bytes(range(16)))
        self.assertEqual(run(bytes.fromhex("660f29c1")).xmm[1], bytes(range(16)))

if __name__ == "__main__":
    unittest.main()
