import pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import ledger_push_115 as mod
class Img:
    def in_rodata(self, a, n): return False
    def read(self, a, n): return bytes(n)
def machine(code, va=0x400000):
    ins = mod.decode_one(bytes(code) + bytes(16), 0, va)
    m = mod.Machine(Img(), [ins])
    m.code = {va: ins}
    return m, ins
class T(unittest.TestCase):
    def test_call_register_resolves_target(self):
        m, ins = machine([0xff, 0xd0])  # call rax
        seen = []
        m.regs[0] = 0x5000
        m.stubs[0x5000] = lambda: seen.append(1)
        m.call(ins)
        self.assertEqual(seen, [1])
    def test_call_register_rex_b(self):
        m, ins = machine([0x41, 0xff, 0xd0])  # call r8
        seen = []
        m.regs[8] = 0x5000
        m.stubs[0x5000] = lambda: seen.append(1)
        m.call(ins)
        self.assertEqual(seen, [1])
    def test_direct_and_slot_controls(self):
        m, ins = machine([0xe8, 0xfb, 0x0f, 0x00, 0x00])  # call 0x401000
        seen = []
        m.stubs[0x401000] = lambda: seen.append(1)
        m.call(ins)
        m2, ins2 = machine([0xff, 0x10])  # call [rax] slot form
        m2.regs[0] = 0x6000
        m2.stubs[0x6000] = lambda: seen.append(2)
        m2.call(ins2)
        self.assertEqual(seen, [1, 2])

if __name__ == "__main__": unittest.main()
