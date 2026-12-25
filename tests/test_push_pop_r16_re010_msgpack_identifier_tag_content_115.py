import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re010_action_msgpack_identifier_115 as ident
import re010_tag_or_content_key_115 as tag

class Img:
    def __init__(self, code):
        self.code = code + bytes(16)
    def read(self, va, n):
        return self.code[:n].ljust(n, b"\0")

def machine(mod):
    m = object.__new__(mod.Machine)
    m.inp, m.out, m.des, m.name = bytearray(64), bytearray(64), bytearray(64), bytearray(64)
    m.heap = []
    m.stack = bytearray([0x5c]) * 0x200
    m.r = [0] * 16
    m.x = [bytes(16)] * 16
    m.flags = dict(z=0, c=0, s=0, o=0, p=0)
    m.r[4] = mod.STACK_TOP - 8
    return m

def step(mod, m, code):
    ins = mod.decode(Img(code), 0x1000)
    m.step(ins, 0x1000 + ins.size)
    return ins

class PushPopR16(unittest.TestCase):
    def check(self, mod):
        top = mod.STACK_TOP
        # 66 50 push ax: RSP -= 2, only AX stored, bytes above untouched
        m = machine(mod); m.r[0] = 0xAABBCCDDEEFF1234
        ins = step(mod, m, b"\x66\x50")
        self.assertEqual((ins.op, ins.w, ins.size), ("push", 16, 2))
        self.assertEqual(m.r[4], top - 10)
        self.assertEqual(bytes(m.stack[-10:-8]), b"\x34\x12")
        self.assertEqual(bytes(m.stack[-8:]), bytes([0x5c]) * 8)
        # 66 41 51 push r9w
        m = machine(mod); m.r[9] = 0x1111222233335678
        step(mod, m, b"\x66\x41\x51")
        self.assertEqual(m.r[4], top - 10)
        self.assertEqual(bytes(m.stack[-10:-8]), b"\x78\x56")
        # 66 58 pop ax: loads 2 bytes, RSP += 2, upper RAX preserved
        m = machine(mod); m.r[0] = 0xAABBCCDDEEFF0000; m.r[4] = top - 10
        m.stack[-10:-8] = b"\x34\x12"
        ins = step(mod, m, b"\x66\x58")
        self.assertEqual((ins.op, ins.w), ("pop", 16))
        self.assertEqual(m.r[0], 0xAABBCCDDEEFF1234)
        self.assertEqual(m.r[4], top - 8)
        # controls: plain push/pop rax move 8 bytes; 66 48 50 REX.W wins (64-bit)
        m = machine(mod); m.r[0] = 0x0123456789ABCDEF
        step(mod, m, b"\x50")
        self.assertEqual(m.r[4], top - 16)
        self.assertEqual(bytes(m.stack[-16:-8]), (0x0123456789ABCDEF).to_bytes(8, "little"))
        m.r[0] = 0
        step(mod, m, b"\x58")
        self.assertEqual((m.r[0], m.r[4]), (0x0123456789ABCDEF, top - 8))
        m = machine(mod); m.r[0] = 0x0123456789ABCDEF
        step(mod, m, b"\x66\x48\x50")
        self.assertEqual(m.r[4], top - 16)
        # push rsp stores the value from before the decrement; pop rsp keeps the loaded value
        m = machine(mod)
        step(mod, m, b"\x54")
        self.assertEqual(int.from_bytes(m.stack[-16:-8], "little"), top - 8)
        m = machine(mod); m.stack[-8:] = (0x0000700000001000).to_bytes(8, "little")
        step(mod, m, b"\x5c")
        self.assertEqual(m.r[4], 0x0000700000001000)
    def test_identifier(self): self.check(ident)
    def test_tag_content(self): self.check(tag)

if __name__ == "__main__":
    unittest.main()
