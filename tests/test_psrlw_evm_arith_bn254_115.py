"""PSRLW (66 0F D1) in the evm-arith-opcodes and evm-bn254-precompiles interpreters."""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import evm_arith_opcodes_115 as arith  # noqa: E402
import evm_bn254_precompiles_115 as bn254  # noqa: E402

DST = 0x8001_4002_2004_1008_0801_8000_FFFF_1234
SHR4 = 0x0800_0400_0200_0100_0080_0800_0FFF_0123


class FakeImage:
    relative, imports = {}, {}

    def __init__(self, code):
        self._code = code

    def code(self, va, n):
        return self._code.ljust(n, b"\xc3")[:n]

    def section_of(self, at):
        return (None, None)

    def read(self, at, n):
        return bytes(n)


def run(cls, code, setup):
    m = cls(FakeImage(code))
    setup(m)
    nxt = m.step(0x1000)
    return m, nxt


class PsrlwTest(unittest.TestCase):
    def check_both(self, code, setup, reg, want, want_len):
        for cls in (arith.XMachine, bn254.TraceMachine):
            m, nxt = run(cls, code, setup)
            self.assertEqual(m.xmm[reg], want, cls)
            self.assertEqual(nxt, 0x1000 + want_len, cls)

    def test_register_count_4(self):
        def setup(m):
            m.xmm[1], m.xmm[2] = DST, 4
            m.zf = m.cf = True
        self.check_both(bytes.fromhex("660fd1ca"), setup, 1, SHR4, 4)
        for cls in (arith.XMachine, bn254.TraceMachine):
            m, _ = run(cls, bytes.fromhex("660fd1ca"), setup)
            self.assertTrue(m.zf and m.cf)  # EFLAGS untouched

    def test_count_zero_and_over_15(self):
        for count, want in ((0, DST), (15, 0x0001_0000_0000_0000_0000_0001_0001_0000),
                            (16, 0), (1 << 63, 0)):
            def setup(m, count=count):
                m.xmm[1], m.xmm[2] = DST, count
            self.check_both(bytes.fromhex("660fd1ca"), setup, 1, want, 4)

    def test_memory_source_and_rex(self):
        def setup(m):
            m.xmm[1] = DST
            m.regs[0] = 0x20000
            m.add_region(0x20000, 0x100)
            m.store(0x20000, 8, 4)
        self.check_both(bytes.fromhex("660fd108"), setup, 1, SHR4, 4)

        def rex(m):
            m.xmm[9], m.xmm[10] = DST, 4
        self.check_both(bytes.fromhex("66450fd1ca"), rex, 9, SHR4, 5)

    def test_mandatory_prefix(self):
        for code in (bytes.fromhex("0fd1ca"), bytes.fromhex("f20fd1ca"),
                     bytes.fromhex("f3660fd1ca")):
            for cls in (arith.XMachine, bn254.TraceMachine):
                with self.assertRaises(Exception, msg=(code.hex(), cls)):
                    run(cls, code, lambda m: None)


if __name__ == "__main__":
    unittest.main()
