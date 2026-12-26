"""PUSH imm32/imm16 (0x68) must execute in both funding tools (#115).

Both evaluators executed the sibling ``6a ff`` (``push $-1``) but
rejected ``68 78 56 34 12`` (``push $0x12345678``) and
``66 68 34 12`` (``pushw $0x1234``) as undecodable, and pushed a
full 64-bit slot for ``66 6a ff`` (``pushw $-1``).  The immediate
is sign-extended to the operand size: 66h narrows the 0x68
immediate to imm16 and the stack slot to 16 bits, REX.W keeps the
64-bit slot with an imm32.  Flags are untouched.  Each tool runs
in its own subprocess.
"""
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS = ("funding_rate115", "funding_premium115")
# (hex, rsp delta, pushed value, instruction size)
CASES = [
    ("6878563412", 8, 0x12345678, 5),          # push $0x12345678
    ("68ffffffff", 8, 0xFFFFFFFFFFFFFFFF, 5),  # push $-1, sign-extended
    ("486800000080", 8, 0xFFFFFFFF80000000, 6),  # rex.W push $-2**31
    ("66683412", 2, 0x1234, 4),                # pushw $0x1234
    ("6668ffff", 2, 0xFFFF, 4),                # pushw $-1
    ("66486834120000", 8, 0x1234, 7),          # data16 rex.W push $0x1234
    ("6aff", 8, 0xFFFFFFFFFFFFFFFF, 2),        # sibling push $-1, already worked
    ("666aff", 2, 0xFFFF, 3),                  # pushw $-1
]
SNIPPET = """
import sys
sys.path.insert(0, {tools!r})
import {mod} as m
for hx in {hexes!r}:
    code = bytes.fromhex(hx) + b"\\x90" * 16
    try:
        row = m.decode(lambda va, n, c=code: c[:n], 0x1000)
        mach = m.Machine(None)
        mach.regs[m.RSP] = m.STACK_TOP - 0x100
        mach.cf = mach.zf = True
        mach.step(row)
        delta = m.STACK_TOP - 0x100 - mach.regs[m.RSP]
        value = mach.memory.read(mach.regs[m.RSP], row.width)
        print(hx, delta, hex(value), row.size, mach.cf, mach.zf)
    except Exception as e:
        print(hx, "ERR", e)
"""


def run(mod):
    code = SNIPPET.format(tools=str(ROOT / "tools"), mod=mod,
                          hexes=[case[0] for case in CASES])
    out = subprocess.run([sys.executable, "-c", code], capture_output=True,
                         text=True, check=True)
    return [line.split() for line in out.stdout.splitlines()]


class PushImmFundingTest(unittest.TestCase):
    def test_both_tools(self):
        for mod in TOOLS:
            with self.subTest(mod=mod):
                rows = run(mod)
                self.assertEqual(len(rows), len(CASES))
                for row, (hx, delta, value, size) in zip(rows, CASES):
                    self.assertEqual(
                        row, [hx, str(delta), hex(value), str(size),
                              "True", "True"])


if __name__ == "__main__":
    unittest.main()
