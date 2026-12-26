"""PANDN/POR (66 0F DF/EB) in both decimal tools (#115).

Both evaluators executed the bitwise siblings ``0f 54 c1`` (andps
%xmm1,%xmm0) and ``0f 56 c1`` (orps %xmm1,%xmm0) in register and
memory forms (the amount scaler also executes pand, 66 0f db), but
the packed-integer logical siblings PANDN/POR were not modelled at
all: ``66 0f df c1`` (pandn %xmm1,%xmm0), ``66 0f eb c1`` (por
%xmm1,%xmm0) and the memory forms raised "instruction ... is not
modelled".  The fix adds the identical pandn/por arm to both tools:
bitwise over all 128 bits, pandn computes ~dest & src, memory
operands must be 16-byte aligned like andps/orps, the MMX forms
without 66h and F2/F3 prefixes stay rejected, and a self-pandn
still yields zero even for an unknown register.
Each tool runs in its own subprocess with stubbed shared imports.
"""
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS = ("decimal_amount_scaler_115", "decimal_from_f64_115")
VAL = 0x112233445566778899AABBCCDDEEFF00
MEM = 0x10000000

# (hex, rcx offset, mode, expected xmm0, xmm8, xmm9) as ints or None.
# mode 0: xmm0=VAL^0xff, xmm1=VAL, xmm8=VAL, xmm9=0, mem16 at MEM=VAL.
# mode 1: xmm0 unknown.  mode 2: xmm1 unknown.
MASK = (1 << 128) - 1
CASES = [
    ("0f54c1", 0, 0, (VAL ^ 0xFF) & VAL, VAL, 0),        # sibling andps
    ("0f56c1", 0, 0, (VAL ^ 0xFF) | VAL, VAL, 0),        # sibling orps
    ("660febc1", 0, 0, (VAL ^ 0xFF) | VAL, VAL, 0),      # por %xmm1,%xmm0
    ("660fdfc1", 0, 0, (~(VAL ^ 0xFF) & VAL) & MASK, VAL, 0),  # pandn %xmm1,%xmm0
    ("660feb01", 0, 0, (VAL ^ 0xFF) | VAL, VAL, 0),      # por (%rcx),%xmm0
    ("660fdf01", 0, 0, (~(VAL ^ 0xFF) & VAL) & MASK, VAL, 0),  # pandn (%rcx),%xmm0
    ("660fdfc0", 0, 0, 0, VAL, 0),                       # pandn %xmm0,%xmm0
    ("660fdfc0", 0, 1, 0, VAL, 0),                       # self-pandn of unknown
    ("660febc1", 0, 2, None, VAL, 0),                    # unknown source
    ("66440febc1", 0, 0, VAL ^ 0xFF, VAL | VAL, 0),      # por %xmm1,%xmm8
    ("66450fdfc8", 0, 0, VAL ^ 0xFF, VAL, VAL),          # pandn %xmm8,%xmm9
]
REJECTS = [
    ("660feb01", 1, 0),    # por memory operand misaligned
    ("660fdf01", 1, 0),    # pandn memory operand misaligned
    ("0febc1", 0, 0),      # MMX por without 66h is not modelled
    ("f3660febc1", 0, 0),  # F3 prefix is #UD here
    ("f2660fdfc1", 0, 0),  # F2 prefix is #UD here
]

SNIPPET = """
import sys, types
sys.path.insert(0, {tools!r})
sys.modules['fde_extents'] = types.ModuleType('fde_extents')
import decimal_scaled_u64 as cpu
import {mod} as m
VAL = {val}
MEM = {mem}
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
        for i, b in enumerate(VAL.to_bytes(16, 'little')):
            mach.mem[MEM + i] = b
        mach.set_reg(1, MEM + off)
        mach.set_reg(4, MEM + 0x100)
        for i, b in enumerate(cpu.RETURN_MARK.to_bytes(8, 'little')):
            mach.mem[MEM + 0x100 + i] = b
        mach.xmm[0] = None if mode == 1 else (VAL ^ 0xff).to_bytes(16, 'little')
        mach.xmm[1] = None if mode == 2 else VAL.to_bytes(16, 'little')
        mach.xmm[8] = VAL.to_bytes(16, 'little')
        mach.xmm[9] = bytes(16)
        try:
            mach.run(0x1000)
        except cpu.Done:
            pass
        def show(x):
            return 'None' if x is None else hex(int.from_bytes(x, 'little'))
        print(hx, off, mode, show(mach.xmm[0]), show(mach.xmm[8]), show(mach.xmm[9]))
    except Exception as e:
        print(hx, off, mode, 'ERR', e)
"""


def run_tool(mod, cases):
    out = subprocess.run(
        [sys.executable, "-c", SNIPPET.format(
            tools=str(ROOT / "tools"), mod=mod, val=VAL, mem=MEM, cases=cases)],
        capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return [line.split() for line in out.stdout.strip().splitlines()]


class PandnPorDecimalTest(unittest.TestCase):
    def test_cases(self):
        for mod in TOOLS:
            rows = run_tool(mod, [(hx, off, mode) for hx, off, mode, *_ in CASES])
            self.assertEqual(len(rows), len(CASES), (mod, rows))
            for row, (hx, off, mode, x0, x8, x9) in zip(rows, CASES):
                want = [hx, str(off), str(mode)] + [
                    "None" if v is None else hex(v) for v in (x0, x8, x9)]
                self.assertEqual(row, want, mod)

    def test_rejects(self):
        for mod in TOOLS:
            rows = run_tool(mod, REJECTS)
            self.assertEqual(len(rows), len(REJECTS), (mod, rows))
            for row in rows:
                self.assertEqual(row[3], "ERR", (mod, row))


if __name__ == "__main__":
    unittest.main()
