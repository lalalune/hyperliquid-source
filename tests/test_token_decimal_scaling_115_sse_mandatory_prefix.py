
import collections, pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import decimal_scaled_u64 as cpu
import token_decimal_scaling_115 as mod
def mach():
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0x1001] * 16; m.known = [(1 << 64) - 1] * 16
    m.mem = {0x1000 + i: i for i in range(64)}
    m.xmm = [bytes(range(0x80, 0x90))] * 16
    m.flags = [None] * 5; m.pc = 0x1000; m.notes = 0; m.seen = set(); m.steps = 0
    m.hooks = {}; m.log = []; m.reads = collections.Counter()
    return m
def run(code, mode="two"):
    img = types.SimpleNamespace(data=bytes.fromhex(code) + b"\x90" * 16)
    img.fetch = lambda va: cpu.decode(img.data, 0, va)
    ins = cpu.decode(img.data, 0, 0x1000); m = mach(); m.image = img
    if mode == "two": m.two_byte(ins, ins.key, 64, (ins.rex & 4) << 1, 0x1000)
    elif mode == "step": m.step()
    else: m.sse(ins, ins.key[1], 0x1000)
    return m

class T(unittest.TestCase):
    def test_f2_f3_beat_redundant_66(self):
        # F2/F3 is the mandatory prefix even with a redundant 66, in
        # either order: these 66-only forms are #UD on hardware.
        for code in ("66f20f57c1", "f2660f57c1", "66f30fefc1",
                     "66f20f76c1", "66f20f6fc1"):
            with self.assertRaises(Exception, msg=code):
                run(code)
        # Plain 66 forms still execute; 66+F3 0F 6F is MOVDQU.
        self.assertEqual(run("660f57c1").xmm[0], bytes(16))
        self.assertEqual(run("66f30f6fc1").xmm[0], bytes(range(0x80, 0x90)))
        # 66+F2 0F 2D is CVTSD2SI (F2 wins), same result as F2 alone.
        self.assertEqual(run("66f20f2dc1").regs[0], run("f20f2dc1").regs[0])
if __name__ == "__main__":
    unittest.main()
