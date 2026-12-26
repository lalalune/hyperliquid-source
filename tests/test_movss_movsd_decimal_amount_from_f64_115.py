"""MOVSS/MOVSD (F3/F2 0F 10/11) in both decimal tools (#115).

Both evaluators executed the packed siblings ``0f 10 c1`` (movups
%xmm1,%xmm0) and ``0f 28 c1`` (movaps %xmm1,%xmm0), but the scalar
forms were rejected outright: ``f3 0f 10 c1`` (movss %xmm1,%xmm0),
``f2 0f 10 c1`` (movsd %xmm1,%xmm0), the memory loads and the stores
all raised "scalar float move ...".  The fix adds the identical
movss/movsd arm to both tools: the register form merges the low 4/8
bytes into the destination keeping its upper bytes, the memory load
zero-extends (no alignment requirement), the store writes only the
low 4/8 bytes, unknown merge operands make the destination unknown,
and a 66h prefix alongside F2/F3 stays unmodelled.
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
DEST = VAL ^ 0xFF

# (hex, rcx offset, mode, expected xmm0, xmm8, mem16) as ints or None.
# mode 0: xmm0=VAL^0xff, xmm1=VAL, xmm8=VAL, mem16 at MEM=VAL.
# mode 1: xmm0 unknown.  mode 2: xmm1 unknown.  mode 3: memory unknown.
CASES = [
    ("0f10c1", 0, 0, VAL, VAL, VAL),                       # sibling movups
    ("f30f10c1", 0, 0, (DEST & ~0xFFFFFFFF) | (VAL & 0xFFFFFFFF), VAL, VAL),
    ("f20f10c1", 0, 0, (DEST & ~0xFFFFFFFFFFFFFFFF) | (VAL & 0xFFFFFFFFFFFFFFFF), VAL, VAL),
    ("f30f1001", 0, 0, VAL & 0xFFFFFFFF, VAL, VAL),        # movss (%rcx),%xmm0
    ("f20f1001", 0, 0, VAL & 0xFFFFFFFFFFFFFFFF, VAL, VAL),  # movsd (%rcx),%xmm0
    ("f30f1001", 1, 0, (VAL >> 8) & 0xFFFFFFFF, VAL, VAL),   # unaligned load
    ("f30f1101", 0, 0, DEST, VAL, (VAL & ~0xFFFFFFFF) | (DEST & 0xFFFFFFFF)),
    ("f20f1101", 0, 0, DEST, VAL, (VAL & ~0xFFFFFFFFFFFFFFFF) | (DEST & 0xFFFFFFFFFFFFFFFF)),
    ("f3410f11c0", 0, 0, DEST, (VAL & ~0xFFFFFFFF) | (DEST & 0xFFFFFFFF), VAL),
    ("f3440f10c1", 0, 0, DEST, (VAL & ~0xFFFFFFFF) | (VAL & 0xFFFFFFFF), VAL),
    ("f30f10c1", 0, 1, None, VAL, VAL),                    # unknown destination
    ("f30f10c1", 0, 2, None, VAL, VAL),                    # unknown source
    ("f30f1001", 0, 1, VAL & 0xFFFFFFFF, VAL, VAL),        # load ignores dest
    ("f30f1001", 0, 3, None, VAL, 0),                      # unknown memory
]
REJECTS = [
    ("66f30f10c1", 0, 0),  # 66h alongside F3 is not modelled
    ("66f20f1101", 0, 0),  # 66h alongside F2 is not modelled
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
        if mode != 3:
            for i, b in enumerate(VAL.to_bytes(16, 'little')):
                mach.mem[MEM + i] = b
        mach.set_reg(1, MEM + off)
        mach.set_reg(4, MEM + 0x100)
        for i, b in enumerate(cpu.RETURN_MARK.to_bytes(8, 'little')):
            mach.mem[MEM + 0x100 + i] = b
        mach.xmm[0] = None if mode == 1 else (VAL ^ 0xff).to_bytes(16, 'little')
        mach.xmm[1] = None if mode == 2 else VAL.to_bytes(16, 'little')
        mach.xmm[8] = VAL.to_bytes(16, 'little')
        try:
            mach.run(0x1000)
        except cpu.Done:
            pass
        def show(x):
            return 'None' if x is None else hex(int.from_bytes(x, 'little'))
        mem = bytes(mach.mem.get(MEM + i, 0) for i in range(16))
        print(hx, off, mode, show(mach.xmm[0]), show(mach.xmm[8]), hex(int.from_bytes(mem, 'little')))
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


class MovssMovsdDecimalTest(unittest.TestCase):
    def test_cases(self):
        for mod in TOOLS:
            rows = run_tool(mod, [(hx, off, mode) for hx, off, mode, *_ in CASES])
            self.assertEqual(len(rows), len(CASES), (mod, rows))
            for row, (hx, off, mode, x0, x8, mem) in zip(rows, CASES):
                want = [hx, str(off), str(mode)] + [
                    "None" if v is None else hex(v) for v in (x0, x8, mem)]
                self.assertEqual(row, want, mod)

    def test_rejects(self):
        for mod in TOOLS:
            rows = run_tool(mod, REJECTS)
            self.assertEqual(len(rows), len(REJECTS), (mod, rows))
            for row in rows:
                self.assertEqual(row[3], "ERR", (mod, row))


if __name__ == "__main__":
    unittest.main()
