"""MOVDQA (66 0F 6F/7F) / MOVDQU (F3 0F 6F/7F) in both dex tools (#115).

Both evaluators executed the aligned/unaligned packed-move siblings
``0f 28 01`` (movaps (%rcx),%xmm0) and ``0f 10 01`` (movups
(%rcx),%xmm0) but rejected ``66 0f 6f c1`` (movdqa %xmm1,%xmm0),
``f3 0f 6f c1`` (movdqu %xmm1,%xmm0) and the 0F 7F store forms as
unsupported opcode 0xf6f/0xf7f.  The fix decodes 0F 6F/7F with a
ModRM: the F3 prefix selects MOVDQU, a lone 66 selects MOVDQA,
when both appear F3 wins over 66 in either order (as on
hardware), and the bare MMX MOVQ form stays
rejected.  MOVDQA memory operands must be 16-byte aligned, like
MOVAPS; MOVDQU memory operands may be unaligned, like MOVUPS.
Each tool runs in its own subprocess with stubbed shared imports.
"""
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS = ("dex_registry_entry_stages_115", "dex_registry_stage_writers_115")
VAL = 0x112233445566778899AABBCCDDEEFF00
MEM = 0x10000000

# (hex, rcx offset, expected xmm0, xmm1, xmm8, mem16 at MEM as int)
# xmm0 starts VAL^0xff, xmm1 VAL, xmm8 0, mem16 at MEM holds VAL.
CASES = [
    ("0f2801", 0, VAL, VAL, 0, VAL),                    # sibling movaps load
    ("0f1001", 0, VAL, VAL, 0, VAL),                    # sibling movups load
    ("660f6fc1", 0, VAL, VAL, 0, VAL),                  # movdqa %xmm1,%xmm0
    ("f30f6fc1", 0, VAL, VAL, 0, VAL),                  # movdqu %xmm1,%xmm0
    ("660f7fc1", 0, VAL ^ 0xFF, VAL ^ 0xFF, 0, VAL),    # movdqa %xmm0,%xmm1
    ("660f6f01", 0, VAL, VAL, 0, VAL),                  # movdqa (%rcx),%xmm0
    ("f30f6f01", 1, VAL >> 8, VAL, 0, VAL),             # movdqu 1(%rcx) unaligned
    ("660f7f01", 0, VAL ^ 0xFF, VAL, 0, VAL ^ 0xFF),    # movdqa %xmm0,(%rcx)
    ("f30f7f01", 1, VAL ^ 0xFF, VAL, 0,
     0x2233445566778899AABBCCDDEEFFFF00),               # movdqu store unaligned
    ("66440f6fc1", 0, VAL ^ 0xFF, VAL, VAL, VAL),       # movdqa %xmm1,%xmm8
    ("66450f6fc8", 0, VAL ^ 0xFF, VAL, 0, VAL),         # movdqa %xmm8,%xmm9
    ("f3660f6fc1", 0, VAL, VAL, 0, VAL),                # f3+66: F3 wins, movdqu
    ("66f30f6fc1", 0, VAL, VAL, 0, VAL),                # 66+f3: F3 wins, movdqu
    ("66f30f6f01", 1, VAL >> 8, VAL, 0, VAL),           # 66+f3 unaligned load ok
    ("f3660f6f01", 1, VAL >> 8, VAL, 0, VAL),           # f3+66 unaligned load ok
    ("f3660f7f01", 1, VAL ^ 0xFF, VAL, 0,
     0x2233445566778899AABBCCDDEEFFFF00),               # f3+66 unaligned store ok
]
REJECTS = [
    ("660f6f01", 1),   # movdqa load misaligned
    ("660f7f01", 1),   # movdqa store misaligned
    ("0f6fc1", 0),     # bare MMX movq %mm1,%mm0 stays rejected
    ("0f7fc1", 0),     # bare MMX movq %mm0,%mm1 stays rejected
]

SNIPPET = """
import sys, types
sys.path.insert(0, {tools!r})
for name in ('elf_index', 'fde_extents'):
    sys.modules[name] = types.ModuleType(name)
eng = types.ModuleType('hip3_subrecord_helpers_115')
class Reject(Exception): pass
eng.Reject = Reject
eng.TARGET = None; eng.SHA115 = ''; eng.Image = object
eng.sx = lambda v, bits: v - (1 << bits) if v >> (bits - 1) & 1 else v
sys.modules['hip3_subrecord_helpers_115'] = eng
import {mod} as m
VAL = {val}
for hx, off in {cases!r}:
    code = bytes.fromhex(hx) + b'\\xc3' + b'\\x90' * 12
    class Img:
        cache = {{}}
        reloc = {{}}
        def read(self, va, n, c=code):
            return c[va - 0x1000:va - 0x1000 + n].ljust(n, b'\\x90')
    try:
        mach = m.Machine(Img(), set(), {{}}, {{}}, set())
        mach.poke({mem}, VAL.to_bytes(16, 'little') + b'\\x00' * 16)
        mach.regs[1] = {mem} + off
        mach.xmm[0] = VAL ^ 0xff
        mach.xmm[1] = VAL
        mach.run(0x1000)
        print(hx, off, hex(mach.xmm[0]), hex(mach.xmm[1]), hex(mach.xmm[8]),
              hex(int.from_bytes(mach.peek({mem}, 16), 'little')))
    except Exception as e:
        print(hx, off, 'ERR', e)
"""


def run_tool(mod, cases):
    out = subprocess.run(
        [sys.executable, "-c", SNIPPET.format(
            tools=str(ROOT / "tools"), mod=mod, val=VAL, mem=MEM, cases=cases)],
        capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return [line.split() for line in out.stdout.strip().splitlines()]


class MovdqaMovdquTest(unittest.TestCase):
    def test_movdqa_movdqu_both_tools(self):
        cases = [(hx, off) for hx, off, *_ in CASES]
        for mod in TOOLS:
            rows = run_tool(mod, cases)
            self.assertEqual(len(rows), len(CASES), mod)
            for row, (hx, off, x0, x1, x8, mem) in zip(rows, CASES):
                self.assertEqual(
                    row, [hx, str(off), hex(x0), hex(x1), hex(x8), hex(mem)],
                    f"{mod} {hx}")

    def test_rejects_both_tools(self):
        for mod in TOOLS:
            rows = run_tool(mod, REJECTS)
            for row, (hx, off) in zip(rows, REJECTS):
                self.assertEqual(row[:3], [hx, str(off), "ERR"], f"{mod} {hx}")


if __name__ == "__main__":
    unittest.main()
