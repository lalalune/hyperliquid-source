import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import node_runtime_cli_validators_115 as target  # noqa: E402

class NodeCliXchg90Tests(unittest.TestCase):
    def make_cpu(self, code, rax, r8):
        cls = next(v for v in vars(target).values() if isinstance(v, type) and hasattr(v, "step") and hasattr(v, "fetch"))
        m = cls.__new__(cls)
        buf = bytes(code) + b"\x90" * 16
        m.fetch = lambda va, n: buf[va - 0x1000 : va - 0x1000 + n]
        m.regs = [0] * 16
        m.regs[0] = rax
        m.regs[8] = r8
        m.ip = 0x1000
        return m

    def test_rex_b_90_executes_xchg_r8_rax(self):
        m = self.make_cpu(b"\x41\x90", 0x1111_2222_AAAA_BBBB, 0x3333_4444_CCCC_DDDD)
        m.step()
        self.assertEqual(m.regs[0], 0x0000_0000_CCCC_DDDD)
        self.assertEqual(m.regs[8], 0x0000_0000_AAAA_BBBB)

        m2 = self.make_cpu(b"\x49\x90", 0x1111_2222_AAAA_BBBB, 0x3333_4444_CCCC_DDDD)
        m2.step()
        self.assertEqual(m2.regs[0], 0x3333_4444_CCCC_DDDD)
        self.assertEqual(m2.regs[8], 0x1111_2222_AAAA_BBBB)

        m3 = self.make_cpu(b"\x66\x41\x90", 0x1111_2222_AAAA_BBBB, 0x3333_4444_CCCC_DDDD)
        m3.step()
        self.assertEqual(m3.regs[0], 0x1111_2222_AAAA_DDDD)
        self.assertEqual(m3.regs[8], 0x3333_4444_CCCC_BBBB)

if __name__ == "__main__":
    unittest.main()
