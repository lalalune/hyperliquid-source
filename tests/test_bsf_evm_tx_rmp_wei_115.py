"""Plain BSF (0F BC without F3) must execute in both EVM tools (#115).

Both evaluators handled TZCNT (F3 0F BC) and plain BSR (0F BD) but
rejected plain BSF with "bsf is outside the supported subset",
although e.g. ``0f bc c1`` is ``bsf %ecx,%eax``.  BSF differs from
TZCNT on a zero source: it sets ZF and leaves the destination
unchanged instead of writing the operand size and setting CF.
Each tool runs in its own subprocess.
"""
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS = ("evm_tx_rmp_structs_115", "evm_wei_user_record_115")
# (hex, rcx, rax before) -> printed "rax zf cf" or ERR
CASES = [
    ("0fbcc1", 0b101000, 0xDEAD),        # bsf eax, ecx -> 3
    ("0fbcc1", 0, 0xDEADBEEF),           # zero source: dest unchanged, ZF=1
    ("480fbcc1", 1 << 40, 0),            # bsf rax, rcx -> 40
    ("660fbcc1", 0x8000, 0xFFFF0000),    # bsf ax, cx -> 15, upper bits kept
    ("660fbcc1", 0x10000, 0x12345678),   # r/m16 zero: dest unchanged, ZF=1
    ("f30fbcc1", 0, 0),                  # tzcnt eax, ecx -> 32, CF=1 (unchanged)
    ("f30fbcc1", 8, 0),                  # tzcnt -> 3, CF=0
    ("f20fbcc1", 8, 0),                  # F2 form is #UD, still rejected
]
SNIPPET = """
import sys
sys.path.insert(0, {tools!r})
import {mod} as m
class Img:
    relative = {{}}
    def code(self, va, n): return bytes(n)
    def section_of(self, at): return (None, None)
    def read(self, at, n): return bytes(n)
for hx, rcx, rax in {cases!r}:
    code = bytes.fromhex(hx)
    mach = m.Machine(Img(), {{0x1000 + i: b for i, b in enumerate(code)}})
    mach.regs[1] = rcx
    mach.regs[0] = rax
    try:
        mach.step(0x1000)
        print(hx, rcx, hex(mach.regs[0]), mach.zf, mach.cf)
    except Exception as e:
        print(hx, rcx, "ERR", e)
"""


def run(mod):
    code = SNIPPET.format(tools=str(ROOT / "tools"), mod=mod, cases=CASES)
    out = subprocess.run([sys.executable, "-c", code], capture_output=True,
                         text=True, check=True)
    return [line.split() for line in out.stdout.splitlines()]


class BsfTest(unittest.TestCase):
    def test_both_tools(self):
        want = [
            ["0x3", "False", "None"],
            ["0xdeadbeef", "True", "None"],
            ["0x28", "False", "None"],
            ["0xffff000f", "False", "None"],
            ["0x12345678", "True", "None"],
            ["0x20", "False", "True"],
            ["0x3", "False", "False"],
        ]
        for mod in TOOLS:
            with self.subTest(mod=mod):
                rows = run(mod)
                self.assertEqual([r[2:] for r in rows[:7]], want)
                self.assertEqual(rows[7][2], "ERR")


if __name__ == "__main__":
    unittest.main()
