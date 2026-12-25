import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import evm_tx_rmp_structs_115 as target  # noqa: E402

BASE = 0x1000

class FakeImage:
    def __init__(self, code):
        self.buf = bytes(code) + b"\x90" * 16
    def code(self, va, n):
        off = va - BASE
        return self.buf[off:off + n]
    def section_of(self, va):
        return None, None

class MovPushPopR16Tests(unittest.TestCase):
    def make_machine(self, code):
        m = target.Machine(FakeImage(code))
        return m

    def test_mov_r16_imm16_preserves_bits_63_16(self):
        m = self.make_machine(b"\x66\xb8\x34\x12")  # mov ax, 0x1234
        m.regs[0] = 0xAABB_CCDD_EEFF_9999
        m.step(BASE)
        self.assertEqual(m.regs[0], 0xAABB_CCDD_EEFF_1234)

    def test_mov_r32_imm32_still_zero_extends(self):
        m = self.make_machine(b"\xb8\x78\x56\x34\x12")  # mov eax, 0x12345678
        m.regs[0] = 0xAABB_CCDD_EEFF_9999
        m.step(BASE)
        self.assertEqual(m.regs[0], 0x0000_0000_1234_5678)

    def test_push_pop_r16_moves_two_bytes_and_preserves_upper(self):
        m = self.make_machine(b"\x66\x50\x66\x58")  # push ax; pop ax
        m.regs[0] = 0xAABB_CCDD_EEFF_1234
        rsp = m.regs[4]
        nxt = m.step(BASE)
        self.assertEqual(m.regs[4], rsp - 2)
        self.assertEqual(m.load(m.regs[4], 2), 0x1234)
        m.regs[0] = 0x1111_2222_3333_FFFF
        m.step(nxt)
        self.assertEqual(m.regs[4], rsp)
        self.assertEqual(m.regs[0], 0x1111_2222_3333_1234)

    def test_push_r64_still_moves_eight_bytes(self):
        m = self.make_machine(b"\x50\x58")  # push rax; pop rax
        m.regs[0] = 0xAABB_CCDD_EEFF_1234
        rsp = m.regs[4]
        nxt = m.step(BASE)
        self.assertEqual(m.regs[4], rsp - 8)
        m.regs[0] = 0
        m.step(nxt)
        self.assertEqual(m.regs[4], rsp)
        self.assertEqual(m.regs[0], 0xAABB_CCDD_EEFF_1234)

    def test_ff_push_r16_moves_two_bytes(self):
        m = self.make_machine(b"\x66\xff\xf0")  # push ax (FF /6)
        m.regs[0] = 0xAABB_CCDD_EEFF_1234
        rsp = m.regs[4]
        m.step(BASE)
        self.assertEqual(m.regs[4], rsp - 2)
        self.assertEqual(m.load(m.regs[4], 2), 0x1234)

if __name__ == "__main__":
    unittest.main()
