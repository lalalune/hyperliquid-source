import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
core = types.ModuleType("decimal_scaled_u64")
core.STACK = 0x100000; core.U64 = (1 << 64) - 1; core.RSP = 4; core.RETURN_MARK = 0
core.PREFIXES = (0x66, 0xf2, 0xf3, 0xf0, 0x67, 0x2e, 0x3e, 0x26, 0x64, 0x65)
core.CALLER_SAVED = (); core.RAX = core.RDI = core.RSI = core.RDX = core.RCX = 0
def _fail(msg): raise RuntimeError(msg)
core.fail = _fail
class _Machine:
    def operand(self, insn): return ("r", 2)
core.Machine = _Machine; core.Done = Exception; core.Image = object; core.ToolError = Exception
sys.modules["decimal_scaled_u64"] = core
import json_pretty_writers_115 as m

def shuffle(prefix):
    data = bytes([prefix, 0x0f, 0x70, 0xca, 0x1b])  # pshuf xmm1, xmm2, 0x1b
    insn = types.SimpleNamespace(key=(0x0f, 0x70), rep=prefix, wide16=False, off=0, modrm=3, rex=0, size=5)
    emu = m.Emu.__new__(m.Emu)
    emu.image = types.SimpleNamespace(fetch=lambda pc: insn, data=data)
    emu.xmm = [bytes(16)] * 16
    emu.xmm[1] = bytes(range(0xa0, 0xb0))          # destination
    emu.xmm[2] = bytes(range(0x10, 0x20))          # source words 0x1110..0x1f1e
    emu.seen = set(); emu.pc = 0
    emu.step()
    return emu.xmm[1]

class JsonPretty(unittest.TestCase):
    def test_pshuflw_f2_shuffles_low_preserves_dest_high(self):
        # imm 0x1b selects low words 3,2,1,0; high qword stays destination's
        self.assertEqual(shuffle(0xf2), bytes.fromhex("1617141512131011") + bytes(range(0xa8, 0xb0)))
    def test_pshufhw_f3_shuffles_high_preserves_dest_low(self):
        self.assertEqual(shuffle(0xf3), bytes(range(0xa0, 0xa8)) + bytes.fromhex("1e1f1c1d1a1b1819"))
    def test_expect_close_masks_has_byte(self):
        self.assertEqual(m.expect_close(None, (b"", b"  ", 2, 256, 64)), ("ret", b"}", (1, 0)))
        self.assertEqual(m.expect_close(None, (b"", b"  ", 2, 257, 64))[2], (1, 1))
if __name__ == "__main__":
    unittest.main()
