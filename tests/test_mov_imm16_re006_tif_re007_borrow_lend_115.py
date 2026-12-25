import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re006_tif_codec_115 as tif
import re007_borrow_lend_codec_115 as borrow

def image(mod, code):
    img = object.__new__(mod.Image)  # real class (isinstance checks), synthetic bytes
    img.data = code + bytes(32)
    img.cache = {}
    img.read = lambda va, n: img.data[va:va + n]
    return img

# 66 b8 34 12 c3        mov ax, 0x1234 ; ret
# 66 41 b9 78 56 c3     mov r9w, 0x5678 ; ret
# b8 78 56 34 12 c3     mov eax, 0x12345678 ; ret
# 48 b8 <imm64> c3      mov rax, imm64 ; ret
CASES = [
    (bytes.fromhex("66b83412c3"), 0, 0x1234, 2, 4),
    (bytes.fromhex("6641b97856c3"), 9, 0x5678, 2, 5),
    (bytes.fromhex("b878563412c3"), 0, 0x12345678, 4, 5),
    (bytes.fromhex("48b88877665544332211c3"), 0, 0x1122334455667788, 8, 10),
]

class MovImm16(unittest.TestCase):
    def check(self, mod):
        for code, reg, imm, size, length in CASES:
            ins = mod.decode(image(mod, code), 0)
            self.assertEqual((ins.op, ins.reg, ins.imm, ins.size, ins.length),
                             ("movimm", reg, imm, size, length), code.hex())
        # Executing mov ax, imm16 preserves bits above bit 15.
        m = mod.Machine(image(mod, bytes.fromhex("66b83412c3")), {})
        m.regs[0] = 0xAABBCCDD_EEFF0011
        m.run(0)
        self.assertEqual(m.regs[0], 0xAABBCCDD_EEFF1234)
    def test_re006_tif(self): self.check(tif)
    def test_re007_borrow_lend(self): self.check(borrow)

if __name__ == "__main__":
    unittest.main()
