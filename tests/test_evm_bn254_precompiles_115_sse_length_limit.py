import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import evm_bn254_precompiles_115 as mod
def run(code):
    data = bytes.fromhex(code) + b"\x90" * 24
    img = types.SimpleNamespace(relative={}, imports={})
    img.code = lambda va, n: data[:n].ljust(n, b"\x90")
    img.read = lambda va, n: data[:n].ljust(n, b"\x90")
    img.section_of = lambda at: (None, None)
    m = mod.TraceMachine.__new__(mod.TraceMachine)
    m.image = img; m.override = {}; m.cache = {}; m.regs = [0x1000] * 16
    m.xmm = [0x80000000000000008000000000000000] * 16
    m.zf = m.sf = m.cf = m.pf = False; m.regions = []; m.stubs = {}; m.words = {}
    m.steps = 0; m.writes = set(); m.stops = {}; m.seen = set()
    m.step(0x1000)
    return m
class T(unittest.TestCase):
    def test_prefix_precedence_and_length(self):
        for code in ['2e2e2e2e2e2e2e2e2e2e2e2e660fd1c1', '666666666666666666666666660fd1c1', '646464646464646464646464660fd1c1']:
            with self.assertRaises(Exception, msg=code):
                run(code)
        for code in ['660fd1c1', '2e660fd1c1', '2e2e2e2e2e2e2e2e2e2e2e660fd1c1']:
            run(code)
if __name__ == "__main__":
    unittest.main()
