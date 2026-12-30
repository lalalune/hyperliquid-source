import collections, pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import decimal_scaled_u64 as cpu
import state_export_route115 as mod
def mach():
    m = mod.StubMachine.__new__(mod.StubMachine)
    m.regs = [0x1000] * 16; m.known = [(1 << 64) - 1] * 16
    m.mem = {0x1000 + i: i for i in range(64)}
    m.xmm = [bytes(range(0x80, 0x90))] * 16
    m.flags = [None] * 5; m.pc = 0x1000; m.notes = 0; m.seen = set(); m.steps = 0
    m.hooks = {}; m.log = []; m.reads = collections.Counter()
    return m
def run(code):
    img = types.SimpleNamespace(data=bytes.fromhex(code) + b"\x90" * 16)
    img.fetch = lambda va: cpu.decode(img.data, 0, va)
    ins = cpu.decode(img.data, 0, 0x1000); m = mach(); m.image = img
    m.two_byte(ins, ins.key, 64, (ins.rex & 4) << 1, 0x1000)
    return m
class T(unittest.TestCase):
    def test_lock_and_length_refused(self):
        for code in ['f0660f74c1', '67660f7400', '666666666666666666666666660f74c1']:
            with self.assertRaises(Exception, msg=code):
                run(code)
        for code in ['660f74c1', '660f7400', '6666666666666666666666660f74c1']:
            run(code)
if __name__ == "__main__":
    unittest.main()
