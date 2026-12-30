import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


class FakeImage:
    def __init__(self, code):
        self.blob = bytes(code) + bytes(64)

    def offset(self, va):
        return va


class StubDfTests(unittest.TestCase):
    def test_stub_clears_df_set_by_hook(self):
        # stub() models an external callee and poisons the state the
        # ABI does not preserve; DF must be clear on return, so a
        # hook that sets it must not leak it to the caller.
        m = x86_115.Machine(FakeImage([0xC3]))
        m.df = False
        m.stub(lambda machine: setattr(machine, "df", True))
        self.assertFalse(m.df)

    def test_stub_returns_with_df_clear_even_if_caller_set_it(self):
        m = x86_115.Machine(FakeImage([0xC3]))
        m.df = True
        m.stub(lambda machine: None)
        self.assertFalse(m.df)

    def test_string_op_after_stub_call_runs_forward(self):
        # call 0x1000 (stub hook sets DF); mov rsi, src; mov rdi, dst;
        # movsb; ret. The movsb after the call must run forward
        # (DF clear on return). RSI/RDI are reloaded after the call
        # because the stub poisons the volatile registers.
        src = x86_115.HEAP_BASE
        dst = x86_115.HEAP_BASE + 0x100
        code = ([0xE8, 0xFB, 0x0F, 0x00, 0x00]
                + [0x48, 0xBE] + list(src.to_bytes(8, "little"))
                + [0x48, 0xBF] + list(dst.to_bytes(8, "little"))
                + [0xA4, 0xC3])
        m = x86_115.Machine(FakeImage(code))
        m.calls[0x1000] = lambda machine: setattr(machine, "df", True)
        m.memory.put_bytes(src, b"\x42")
        m.run(0, {})
        self.assertEqual(m.memory.bytes_at(dst, 1), b"\x42")
        self.assertEqual(m.regs[x86_115.RSI], src + 1)
        self.assertEqual(m.regs[x86_115.RDI], dst + 1)


if __name__ == "__main__":
    unittest.main()
