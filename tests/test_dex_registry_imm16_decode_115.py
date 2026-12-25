import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import dex_registry_container_writers_115 as container
import dex_registry_entry_stages_115 as entry

class FakeImage:
    def __init__(self, code):
        self.code = code + bytes(16)
        self.cache = {}
    def read(self, va, n):
        return self.code[va:va + n]

def dec(mod, code):
    return mod.decode(FakeImage(bytes(code)), 0)

class Imm16Decode(unittest.TestCase):
    def check_both(self, code, mn, size, b, length):
        for mod in (container, entry):
            ins = dec(mod, code)
            self.assertEqual((ins.mn, ins.size, ins.b, ins.length),
                             (mn, size, b, length), mod.__name__)

    def test_mov_r16_imm16(self):
        # 66 b8 34 12 = mov ax, 0x1234 (two-byte immediate)
        self.check_both([0x66, 0xb8, 0x34, 0x12], 'mov', 2, ('i', 0x1234), 4)

    def test_group1_r16_imm16(self):
        # 66 81 c0 34 12 = add ax, 0x1234
        self.check_both([0x66, 0x81, 0xc0, 0x34, 0x12], 'add', 2, ('i', 0x1234), 5)
        # 66 83 c0 ff = add ax, -1 (imm8 sign-extended, masked to 16 bits)
        self.check_both([0x66, 0x83, 0xc0, 0xff], 'add', 2, ('i', 0xffff), 4)

    def test_accumulator_imm16(self):
        # 66 05 34 12 = add ax, 0x1234 ; 66 3d 34 12 = cmp ax, 0x1234
        self.check_both([0x66, 0x05, 0x34, 0x12], 'add', 2, ('i', 0x1234), 4)
        self.check_both([0x66, 0x3d, 0x34, 0x12], 'cmp', 2, ('i', 0x1234), 4)

    def test_mov_rm16_imm16_and_rex_w_override(self):
        # 66 c7 c0 34 12 = mov ax, 0x1234
        self.check_both([0x66, 0xc7, 0xc0, 0x34, 0x12], 'mov', 2, ('i', 0x1234), 5)
        # 66 48 c7 c0 ff ff ff ff: REX.W wins over 66, imm32 sign-extended
        self.check_both([0x66, 0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff],
                        'mov', 8, ('i', (1 << 64) - 1), 8)

    def test_plain_and_rex_w_forms_unchanged(self):
        # b8 78 56 34 12 = mov eax, 0x12345678
        self.check_both([0xb8, 0x78, 0x56, 0x34, 0x12], 'mov', 4, ('i', 0x12345678), 5)
        # 48 81 c0 ff ff ff ff = add rax, -1
        self.check_both([0x48, 0x81, 0xc0, 0xff, 0xff, 0xff, 0xff],
                        'add', 8, ('i', (1 << 64) - 1), 7)
        # 05 78 56 34 12 = add eax, 0x12345678
        self.check_both([0x05, 0x78, 0x56, 0x34, 0x12], 'add', 4, ('i', 0x12345678), 5)

if __name__ == "__main__":
    unittest.main()
