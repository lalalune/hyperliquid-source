import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import action_router_115 as mod
def run(code):
    data = bytes.fromhex(code) + b"\x90" * 24
    img = types.SimpleNamespace(byte=lambda p: data[p - 0x1000],
                                read=lambda p, n: data[p - 0x1000:p - 0x1000 + n])
    m = mod.Emu.__new__(mod.Emu)
    m.img = img; m.mem = {}; m.r = [0x1000] * 16
    m.cf = m.zf = m.pf = m.sf = m.of = False
    m.visited = set(); m.trace = []; m.rip = 0x1000
    m.xmm = {0: 0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA,
             1: 0x11111111222222223333333344444444}
    m.r[0] = 0x2000; m.r[1] = 0x2001
    for i in range(16):
        m.mem[0x2000 + i] = i
    m.step()
    return m
class T(unittest.TestCase):
    def test_mandatory_prefix_moves(self):
        self.assertEqual(run("0f28c1").xmm[0], 0x11111111222222223333333344444444)
        self.assertEqual(run("660f28c1").xmm[0], 0x11111111222222223333333344444444)
        self.assertEqual(run("0f10c1").xmm[0], 0x11111111222222223333333344444444)
        self.assertEqual(run("660f10c1").xmm[0], 0x11111111222222223333333344444444)
        # movss/movsd reg-reg merge the low lane, keep the upper bits
        self.assertEqual(run("f30f10c1").xmm[0], 0xAAAAAAAAAAAAAAAAAAAAAAAA44444444)
        self.assertEqual(run("f20f10c1").xmm[0], 0xAAAAAAAAAAAAAAAA3333333344444444)
        # movss/movsd from memory zero the upper bits
        self.assertEqual(run("f30f1000").xmm[0], 0x03020100)
        self.assertEqual(run("f20f1000").xmm[0], 0x0706050403020100)
        self.assertEqual(run("2e0f28c1").xmm[0], 0x11111111222222223333333344444444)
        m = run("660f2900")
        self.assertEqual(bytes(m.mem[0x2000 + i] for i in range(16)),
                         (0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA).to_bytes(16, "little"))
    def test_fault_forms_refused(self):
        for code in ["f20f28c1", "f30f28c1", "f20f29c1", "f00f28c1",
                     "660f2801", "2e" * 12 + "660f10c1"]:
            with self.assertRaises(Exception, msg=code):
                run(code)
if __name__ == "__main__":
    unittest.main()
