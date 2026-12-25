import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import node_runtime_env_collect as target  # noqa: E402

class FakeImg:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16
    def read(self, va, n):
        off = va - self.base
        return self.buf[off : off + n]

class DummyCpu:
    def __init__(self, rax, r8):
        self.r = [0] * 16
        self.r[0] = rax
        self.r[8] = r8

class EnvCollectXchg90Tests(unittest.TestCase):
    def test_rex_b_90_decodes_and_executes_xchg_r8_rax(self):
        ins32 = target.decode(FakeImg(b"\x41\x90"), 0x1000)
        cpu32 = DummyCpu(0x1111_2222_AAAA_BBBB, 0x3333_4444_CCCC_DDDD)
        ins32.fn(cpu32)
        self.assertEqual(cpu32.r[0], 0x0000_0000_CCCC_DDDD)
        self.assertEqual(cpu32.r[8], 0x0000_0000_AAAA_BBBB)

        ins64 = target.decode(FakeImg(b"\x49\x90"), 0x1000)
        cpu64 = DummyCpu(0x1111_2222_AAAA_BBBB, 0x3333_4444_CCCC_DDDD)
        ins64.fn(cpu64)
        self.assertEqual(cpu64.r[0], 0x3333_4444_CCCC_DDDD)
        self.assertEqual(cpu64.r[8], 0x1111_2222_AAAA_BBBB)

        ins_nop = target.decode(FakeImg(b"\x90"), 0x1000)
        cpu_n = DummyCpu(0x1111_2222_AAAA_BBBB, 0x3333_4444_CCCC_DDDD)
        ins_nop.fn(cpu_n)
        self.assertEqual(cpu_n.r[0], 0x1111_2222_AAAA_BBBB)
        self.assertEqual(cpu_n.r[8], 0x3333_4444_CCCC_DDDD)

if __name__ == "__main__":
    unittest.main()
