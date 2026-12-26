"""BTS/BTR/BTC and the 0F BA imm8 group must execute in both EVM tools (#115).

Both evaluators executed the sibling ``0f a3 c8`` (bt %ecx,%eax) but
rejected ``0f ab c8`` (bts), ``0f b3 c8`` (btr), ``0f bb c8`` (btc) and
the whole imm8 group ``0f ba /4-/7`` as unsupported opcodes.  CF takes
the bit value before the update; bts sets, btr resets and btc
complements the selected bit; the register bit offset is modulo the
operand size.  Each tool runs in its own subprocess.
"""
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS = ("evm_wei_user_record_115", "evm_stack_memory_opcodes_115")
# (hex, rax, rcx, expected rax, cf)
CASES = [
    ("0fa3c8", 0b1010, 1, 0b1010, True),          # bt sibling, already worked
    ("0fabc8", 0b1010, 2, 0b1110, False),         # bts sets a clear bit, CF=old 0
    ("0fabc8", 0b1010, 1, 0b1010, True),          # bts on a set bit, CF=old 1
    ("0fb3c8", 0b1010, 3, 0b0010, True),          # btr resets a set bit
    ("0fb3c8", 0b1010, 0, 0b1010, False),         # btr on a clear bit
    ("0fbbc8", 0b1010, 1, 0b1000, True),          # btc complements 1 -> 0
    ("0fbbc8", 0b1010, 0, 0b1011, False),         # btc complements 0 -> 1
    ("0fbae003", 0b1010, 0, 0b1010, True),        # bt $3,%eax
    ("0fbae802", 0b1010, 0, 0b1110, False),       # bts $2,%eax
    ("0fbaf003", 0b1010, 0, 0b0010, True),        # btr $3,%eax
    ("0fbaf800", 0b1010, 0, 0b1011, False),       # btc $0,%eax
    ("0fabc8", 0b1010, 33, 0b1010, True),         # offset modulo 32 -> bit 1
    ("660fbae80f", 0xFFFF0000, 0, 0xFFFF8000, False), # bts $15,%ax: 16-bit, upper kept
    ("480fbbc8", 0, 63, 1 << 63, False),          # btc %rcx,%rax at bit 63
    ("480fbae83f", 0, 0, 1 << 63, False),         # bts $63,%rax
]
RUNNER = """
import sys
sys.path.insert(0, sys.argv[1])
m = __import__(sys.argv[2])
code = bytes.fromhex(sys.argv[3]) + b"\\x90" * 14
class Img:
    def code(self, va, n):
        return code[:n]
mach = m.Machine(Img())
mach.regs[0] = int(sys.argv[4], 0)
mach.regs[1] = int(sys.argv[5], 0)
mach.step(0x1000)
print(hex(mach.regs[0]), mach.cf)
"""


class BitTestFamily(unittest.TestCase):
    def run_case(self, tool, hx, rax, rcx):
        r = subprocess.run([sys.executable, "-c", RUNNER, str(ROOT / "tools"), tool, hx,
                            hex(rax), hex(rcx)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        got_rax, got_cf = r.stdout.split()
        return int(got_rax, 16), got_cf == "True"

    def test_cases(self):
        for tool in TOOLS:
            for hx, rax, rcx, want_rax, want_cf in CASES:
                with self.subTest(tool=tool, hx=hx, rax=rax, rcx=rcx):
                    self.assertEqual(self.run_case(tool, hx, rax, rcx), (want_rax, want_cf))

    def test_invalid_0f_ba_extension_rejected(self):
        for tool in TOOLS:
            with self.subTest(tool=tool):
                r = subprocess.run([sys.executable, "-c", RUNNER, str(ROOT / "tools"), tool,
                                    "0fbae003".replace("e0", "c0"), "0xa", "0"],
                                   capture_output=True, text=True)
                self.assertNotEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
