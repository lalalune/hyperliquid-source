import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import bridge_event_name_codec_115 as target  # noqa: E402

class FakeImage(getattr(target, "Image", object)):
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\xc3" + b"\x90" * 16
        self.cache = {}
        self.reloc = {}
    def read(self, va, n):
        off = va - self.base
        return self.buf[off : off + n]

class RexWOverrides66ImmTests(unittest.TestCase):
    def test_66_48_81_and_05_read_4_byte_imm_when_rex_w_set(self):
        # 66 48 81 C0 78 56 34 12 = add rax, 0x12345678 (REX.W beats 0x66 -> 8 bytes total!)
        img1 = FakeImage(b"\x66\x48\x81\xc0\x78\x56\x34\x12")
        ins1 = target.decode(img1, img1.base)
        self.assertEqual(ins1.size, 8)
        self.assertEqual(ins1.length, 8)
        self.assertEqual(ins1.imm, 0x12345678)

        # 66 48 05 78 56 34 12 = add rax, 0x12345678 (7 bytes total!)
        img2 = FakeImage(b"\x66\x48\x05\x78\x56\x34\x12")
        ins2 = target.decode(img2, img2.base)
        self.assertEqual(ins2.size, 8)
        self.assertEqual(ins2.length, 7)
        self.assertEqual(ins2.imm, 0x12345678)

        # 66 81 C0 34 12 = add ax, 0x1234 (still 16-bit -> 5 bytes total!)
        img3 = FakeImage(b"\x66\x81\xc0\x34\x12")
        ins3 = target.decode(img3, img3.base)
        self.assertEqual(ins3.size, 2)
        self.assertEqual(ins3.length, 5)
        self.assertEqual(ins3.imm, 0x1234)

if __name__ == "__main__":
    unittest.main()
