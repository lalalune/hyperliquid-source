import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import decimal_scaled_u64 as mod
def machine(code):
    img = object.__new__(mod.Image)
    img.data = bytes(code) + bytes(16)
    img.text_va = 0x400000; img.text_off = 0; img.text_size = len(img.data)
    img.cache = {}; img.rodata = (0, 0, 0)
    m = mod.Machine(img); m.pc = 0x400000
    return m
class T(unittest.TestCase):
    def test_push_rsp_stores_original(self):
        m = machine([0x54])  # push rsp
        m.set_reg(mod.RSP, 0x8000)
        m.step()
        self.assertEqual(m.get(mod.RSP, 64), 0x7ff8)
        self.assertEqual(m.load(0x7ff8, 8), 0x8000)
    def test_pop_rsp_keeps_popped_value(self):
        m = machine([0x5c])  # pop rsp
        m.set_reg(mod.RSP, 0x8000)
        m.store(0x8000, 8, 0x9000)
        m.step()
        self.assertEqual(m.get(mod.RSP, 64), 0x9000)
    def test_push_pop_other_controls(self):
        m = machine([0x53])  # push rbx
        m.set_reg(mod.RSP, 0x8000); m.set_reg(mod.RBX, 0x1234)
        m.step()
        self.assertEqual(m.load(0x7ff8, 8), 0x1234)
        m2 = machine([0x5b])  # pop rbx
        m2.set_reg(mod.RSP, 0x8000); m2.store(0x8000, 8, 0x5678)
        m2.step()
        self.assertEqual(m2.get(mod.RBX, 64), 0x5678)
        self.assertEqual(m2.get(mod.RSP, 64), 0x8008)
if __name__ == "__main__": unittest.main()
