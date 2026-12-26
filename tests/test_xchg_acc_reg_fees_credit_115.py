"""XCHG rAX, r16/32/64 (0x91-0x97) must execute in both fees tools (#115).

Both evaluators decoded the 0x90 sibling (NOP, or XCHG rAX,R8 with
REX.B) but rejected 0x91-0x97 as undecodable/unlisted, although e.g.
``91`` is ``xchg %eax,%ecx``, ``66 91`` is ``xchg %ax,%cx``,
``48 91`` is ``xchg %rax,%rcx`` and ``49 91`` is ``xchg %rax,%r9``.
The 16-bit form preserves the upper bits of both registers, the
32-bit form zero-extends both results, REX.W swaps the full 64 bits,
and EFLAGS are untouched.  Each tool runs in its own subprocess.
"""
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS = ("fees_credit_caller_115", "fees_credit_distribution_115")
# (hex, other reg, rax before, other before) -> (rax after, other after)
CASES = [
    ("91", 1, 0x1111111122222222, 0x3333333344444444),
    ("6691", 1, 0x1111111122223333, 0x4444444455556666),
    ("4891", 1, 0x1111111122222222, 0x3333333344444444),
    ("4991", 9, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555),
    ("4191", 9, 0x1111111122222222, 0x3333333344444444),
    ("97", 7, 0x00000000DEADBEEF, 0x00000000CAFEBABE),
    ("4190", 8, 0x1111111122222222, 0x3333333344444444),  # sibling, already worked
]
WANT = [
    (0x44444444, 0x22222222),
    (0x1111111122226666, 0x4444444455553333),
    (0x3333333344444444, 0x1111111122222222),
    (0x5555555555555555, 0xAAAAAAAAAAAAAAAA),
    (0x44444444, 0x22222222),
    (0xCAFEBABE, 0xDEADBEEF),
    (0x44444444, 0x22222222),
]
SNIPPET = """
import sys
sys.path.insert(0, {tools!r})
import {mod} as m
for hx, reg, rax, other in {cases!r}:
    code = bytes.fromhex(hx) + b"\\xc3" + b"\\x90" * 14
    try:
        if hasattr(m, "decode_one"):
            ins = m.decode_one(code, 0, 0x1000)
            ret = m.decode_one(code, ins.size, 0x1000 + ins.size)
            mach = m.Machine(None, [ins, ret])
            mach.regs[0], mach.regs[reg] = rax, other
            mach.cf = mach.zf = True
            mach.run(0x1000)
        else:
            row = m.decode(lambda va, n, c=code: c[:n], 0x1000)
            mach = m.Machine(object())
            mach.regs[0], mach.regs[reg] = rax, other
            mach.cf = mach.zf = True
            mach.step(row)
        print(hx, hex(mach.regs[0]), hex(mach.regs[reg]), mach.cf, mach.zf)
    except Exception as e:
        print(hx, "ERR", e)
"""


def run(mod):
    code = SNIPPET.format(tools=str(ROOT / "tools"), mod=mod, cases=CASES)
    out = subprocess.run([sys.executable, "-c", code], capture_output=True,
                         text=True, check=True)
    return [line.split() for line in out.stdout.splitlines()]


class XchgAccRegTest(unittest.TestCase):
    def test_both_tools(self):
        for mod in TOOLS:
            with self.subTest(mod=mod):
                rows = run(mod)
                self.assertEqual(len(rows), len(CASES))
                for row, (rax, other) in zip(rows, WANT):
                    self.assertEqual(row[1:], [hex(rax), hex(other), "True", "True"])


if __name__ == "__main__":
    unittest.main()
