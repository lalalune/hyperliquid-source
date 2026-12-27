import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_scaled_u64 as M

def size(code):
    return M.decode(bytes(code) + bytes(16), 0, 0).size

class IzRexwTests(unittest.TestCase):
    def test_66_rexw_group81_imm32(self):
        # 66 48 81 c0 <imm32> add rax, imm32 (REX.W wins over 66h)
        self.assertEqual(size([0x66, 0x48, 0x81, 0xc0, 1, 0, 0, 0]), 8)
    def test_66_rexw_imul_imm32(self):
        # 66 48 69 c1 <imm32> imul rax, rcx, imm32
        self.assertEqual(size([0x66, 0x48, 0x69, 0xc1, 1, 0, 0, 0]), 8)
    def test_66_rexw_mov_imm32(self):
        # 66 48 c7 c0 <imm32> mov rax, imm32
        self.assertEqual(size([0x66, 0x48, 0xc7, 0xc0, 1, 0, 0, 0]), 8)
    def test_66_rexw_test_imm32(self):
        # 66 48 f7 c0 <imm32> test rax, imm32
        self.assertEqual(size([0x66, 0x48, 0xf7, 0xc0, 1, 0, 0, 0]), 8)
    def test_controls_unchanged(self):
        self.assertEqual(size([0x66, 0x81, 0xc0, 1, 0]), 5)        # add ax, imm16
        self.assertEqual(size([0x48, 0x81, 0xc0, 1, 0, 0, 0]), 7)  # add rax, imm32
        self.assertEqual(size([0x81, 0xc0, 1, 0, 0, 0]), 6)        # add eax, imm32

if __name__ == "__main__":
    unittest.main()
