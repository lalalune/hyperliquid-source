"""MOVLPS/MOVHPS/MOVHLPS/MOVLHPS (0F 12/13/16/17) in both decimal tools (#115).

Both evaluators executed the sibling ``0f 10 c1`` (movups %xmm1,%xmm0)
and ``0f 54 c1`` (andps), but the half-move family fell through to the
shared evaluator's "not modelled" error: ``0f 12 c1`` (movhlps),
``0f 16 c1`` (movlhps), the m64 loads ``0f 12 01``/``66 0f 12 01``
(movlps/movlpd) and ``0f 16 01``/``66 0f 16 01`` (movhps/movhpd), and
the m64 stores ``0f 13 01``/``0f 17 01``.  The fix adds the identical
arm to both tools: one 64-bit half moves, the other destination half
is preserved, the m64 operand needs no 16-byte alignment, the 66h and
store register forms stay rejected (#UD), and F2/F3 prefixes stay
rejected (F2/F3 0F 12 are movddup/movsldup, different instructions).
Each tool runs in its own subprocess with stubbed shared imports.
"""
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS = ("decimal_amount_scaler_115", "decimal_from_f64_115")
LO0, HI0 = 0x0123456789ABCDEF, 0xFEDCBA9876543210
LO1, HI1 = 0x1111222233334444, 0x5555666677778888
LO8, HI8 = 0x9999AAAABBBBCCCC, 0xDDDDEEEEFFFF0000
MEMQ, MEMQ2 = 0xA5A5A5A55A5A5A5A, 0x3C3C3C3CC3C3C3C3
X0, X1, X8 = (HI0 << 64) | LO0, (HI1 << 64) | LO1, (HI8 << 64) | LO8
MEM = 0x10000000

# (hex, rcx offset, mode, expected xmm0, xmm8, mem qword at MEM)
# mode 0: xmm0=X0, xmm1=X1, xmm8=X8, mem16 at MEM = MEMQ | MEMQ2<<64.
# mode 1: xmm0 unknown.  mode 2: xmm1 unknown.
CASES = [
    ("0f10c1", 0, 0, X1, X8, MEMQ),                    # sibling movups
    ("0f12c1", 0, 0, (HI0 << 64) | HI1, X8, MEMQ),     # movhlps %xmm1,%xmm0
    ("0f16c1", 0, 0, (LO1 << 64) | LO0, X8, MEMQ),     # movlhps %xmm1,%xmm0
    ("0f1201", 0, 0, (HI0 << 64) | MEMQ, X8, MEMQ),    # movlps (%rcx),%xmm0
    ("660f1201", 0, 0, (HI0 << 64) | MEMQ, X8, MEMQ),  # movlpd (%rcx),%xmm0
    ("0f1601", 0, 0, (MEMQ << 64) | LO0, X8, MEMQ),    # movhps (%rcx),%xmm0
    ("660f1601", 0, 0, (MEMQ << 64) | LO0, X8, MEMQ),  # movhpd (%rcx),%xmm0
    ("0f1201", 8, 0, (HI0 << 64) | MEMQ2, X8, MEMQ),   # m64 at +8, no align16
    ("440f12c1", 0, 0, X0, (HI8 << 64) | HI1, MEMQ),   # movhlps %xmm1,%xmm8
    ("0f1301", 0, 0, X0, X8, LO0),                     # movlps %xmm0,(%rcx)
    ("660f1301", 0, 0, X0, X8, LO0),                   # movlpd %xmm0,(%rcx)
    ("0f1701", 0, 0, X0, X8, HI0),                     # movhps %xmm0,(%rcx)
    ("660f1701", 0, 0, X0, X8, HI0),                   # movhpd %xmm0,(%rcx)
    ("0f12c1", 0, 2, None, X8, MEMQ),                  # unknown source
    ("0f1201", 0, 1, None, X8, MEMQ),                  # unknown destination
]
REJECTS = [
    ("660f12c1", 0, 0),  # movlpd register form is #UD
    ("660f16c1", 0, 0),  # movhpd register form is #UD
    ("0f13c1", 0, 0),    # movlps store register form is #UD
    ("0f17c1", 0, 0),    # movhps store register form is #UD
    ("f30f12c1", 0, 0),  # movsldup, a different instruction
    ("f20f12c1", 0, 0),  # movddup, a different instruction
    ("f30f16c1", 0, 0),  # F3 prefix is #UD here
]

SNIPPET = """
import sys, types
sys.path.insert(0, {tools!r})
sys.modules['fde_extents'] = types.ModuleType('fde_extents')
import decimal_scaled_u64 as cpu
import {mod} as m
X0, X1, X8, MEM16, MEM = {x0}, {x1}, {x8}, {mem16}, {mem}
for hx, off, mode in {cases!r}:
    code = bytes.fromhex(hx) + b'\\xc3' + b'\\x90' * 12
    class Img:
        data = code
        cache = {{}}
        def fetch(self, va):
            return cpu.decode(self.data, va - 0x1000, va)
        def read_only(self, va):
            return None
    try:
        mach = m.Machine(Img())
        mach.pending, mach.touches, mach.first_bad, mach.stats = {{}}, 0, {{}}, {{}}
        for i, b in enumerate(MEM16.to_bytes(16, 'little')):
            mach.mem[MEM + i] = b
        mach.set_reg(1, MEM + off)
        mach.set_reg(4, MEM + 0x100)
        for i, b in enumerate(cpu.RETURN_MARK.to_bytes(8, 'little')):
            mach.mem[MEM + 0x100 + i] = b
        mach.xmm[0] = None if mode == 1 else X0.to_bytes(16, 'little')
        mach.xmm[1] = None if mode == 2 else X1.to_bytes(16, 'little')
        mach.xmm[8] = X8.to_bytes(16, 'little')
        try:
            mach.run(0x1000)
        except cpu.Done:
            pass
        def show(x):
            return 'None' if x is None else hex(int.from_bytes(x, 'little'))
        memq = int.from_bytes(bytes(mach.mem.get(MEM + i, 0) for i in range(8)), 'little')
        print(hx, off, mode, show(mach.xmm[0]), show(mach.xmm[8]), hex(memq))
    except Exception as e:
        print(hx, off, mode, 'ERR', e)
"""


def run_tool(mod, cases):
    out = subprocess.run(
        [sys.executable, "-c", SNIPPET.format(
            tools=str(ROOT / "tools"), mod=mod, x0=X0, x1=X1, x8=X8,
            mem16=(MEMQ2 << 64) | MEMQ, mem=MEM, cases=cases)],
        capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return [line.split() for line in out.stdout.strip().splitlines()]


class MovlpsMovhpsDecimalTest(unittest.TestCase):
    def test_cases(self):
        for mod in TOOLS:
            rows = run_tool(mod, [(hx, off, mode) for hx, off, mode, *_ in CASES])
            self.assertEqual(len(rows), len(CASES), (mod, rows))
            for row, (hx, off, mode, x0, x8, memq) in zip(rows, CASES):
                want = [hx, str(off), str(mode)] + [
                    "None" if v is None else hex(v) for v in (x0, x8, memq)]
                self.assertEqual(row, want, mod)

    def test_rejects(self):
        for mod in TOOLS:
            rows = run_tool(mod, REJECTS)
            self.assertEqual(len(rows), len(REJECTS), (mod, rows))
            for row in rows:
                self.assertEqual(row[3], "ERR", (mod, row))


if __name__ == "__main__":
    unittest.main()
