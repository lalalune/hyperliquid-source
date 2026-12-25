import importlib, pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
MODULES = ['bole_rate115', 'book_insert_ring_115', 'book_peer_links_115', 'const_name_flow_115', 'mid_market_order_builder_115']

def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, n: data[va - 0x1000:va - 0x1000 + n]

class CmpxchgTests(unittest.TestCase):
    def test_decode_and_execute(self):
        for name in MODULES:
            with self.subTest(module=name):
                target = importlib.import_module(name)
                # cmpxchg rbx, rcx  (48 0f b1 cb)
                row = target.decode(window([0x48, 0x0F, 0xB1, 0xCB]), 0x1000)
                self.assertEqual((row.op, row.width), ("cmpxchg", 8))
                self.assertEqual((row.a, row.b), (("r", target.RBX), ("r", target.RCX)))
                machine = target.Machine.__new__(target.Machine)
                machine.regs = [0] * 16
                machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
                machine.regs[target.RAX] = 7
                machine.regs[target.RBX] = 7
                machine.regs[target.RCX] = 9
                machine.step(row)
                self.assertEqual(machine.regs[target.RBX], 9)
                self.assertTrue(machine.zf)
                machine.regs[target.RAX] = 5
                machine.regs[target.RBX] = 7
                machine.step(target.decode(window([0x48, 0x0F, 0xB1, 0xCB]), 0x1000))
                self.assertEqual(machine.regs[target.RBX], 7)
                self.assertEqual(machine.regs[target.RAX], 7)
                self.assertFalse(machine.zf)
if __name__ == "__main__":
    unittest.main()
