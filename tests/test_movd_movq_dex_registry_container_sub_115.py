"""MOVD/MOVQ (66 0F 6E/7E, F3 0F 7E) in both dex registry tools (#115).

Both evaluators executed the packed-move sibling ``0f 28 01``
(movaps (%rcx),%xmm0) but rejected ``66 0f 6e ca`` (movd %edx,%xmm1),
``66 48 0f 6e ca`` (movq %rdx,%xmm1), the 66 0F 7E store forms and
``f3 0f 7e c1`` (movq %xmm1,%xmm0) as unsupported opcode 0xf6e/0xf7e.
The fix decodes 0F 6E/7E with a ModRM: a lone 66 selects MOVD, or
MOVQ with REX.W, between xmm and r/m32/64; F3 0F 7E is MOVQ
xmm, xmm/m64; the bare MMX forms stay rejected.  XMM loads zero the
upper bits and a 32-bit GPR destination zero-extends.
Each tool runs in its own subprocess with stubbed shared imports.
"""
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS = ("dex_registry_container_writers_115", "dex_registry_sub_deployers_115")
VAL = 0x112233445566778899AABBCCDDEEFF00
X2 = 0xF0E1D2C3B4A5968778695A4B3C2D1E0F
MEM = 0x10000000
RDX = 0xAABBCCDD11223344

# (hex, expected xmm0, xmm1, xmm8, rax, mem16 at MEM as int)
# xmm0 starts VAL^0xff, xmm1/xmm2 VAL/X2, rax all-ones, rdx RDX,
# r10 0x123456789abcdef0, mem16 at MEM holds VAL, rcx = MEM.
CASES = [
    ("0f2801", VAL, VAL, 0, (1 << 64) - 1, VAL),               # sibling movaps
    ("660f6eca", VAL ^ 0xFF, 0x11223344, 0, (1 << 64) - 1, VAL),   # movd %edx,%xmm1
    ("66480f6eca", VAL ^ 0xFF, RDX, 0, (1 << 64) - 1, VAL),        # movq %rdx,%xmm1
    ("660f6e09", VAL ^ 0xFF, 0xDDEEFF00, 0, (1 << 64) - 1, VAL),   # movd (%rcx),%xmm1
    ("66480f6e09", VAL ^ 0xFF, 0x99AABBCCDDEEFF00, 0,
     (1 << 64) - 1, VAL),                                          # movq (%rcx),%xmm1
    ("660f7ed0", VAL ^ 0xFF, VAL, 0, 0x3C2D1E0F, VAL),             # movd %xmm2,%eax
    ("66480f7ed0", VAL ^ 0xFF, VAL, 0, 0x78695A4B3C2D1E0F, VAL),   # movq %xmm2,%rax
    ("660f7e11", VAL ^ 0xFF, VAL, 0, (1 << 64) - 1,
     (VAL & ~0xFFFFFFFF) | 0x3C2D1E0F),                            # movd %xmm2,(%rcx)
    ("66480f7e11", VAL ^ 0xFF, VAL, 0, (1 << 64) - 1,
     (VAL & ~0xFFFFFFFFFFFFFFFF) | 0x78695A4B3C2D1E0F),            # movq %xmm2,(%rcx)
    ("f30f7ec1", 0x99AABBCCDDEEFF00, VAL, 0, (1 << 64) - 1, VAL),  # movq %xmm1,%xmm0
    ("f30f7e01", 0x99AABBCCDDEEFF00, VAL, 0, (1 << 64) - 1, VAL),  # movq (%rcx),%xmm0
    ("66440f6ec2", VAL ^ 0xFF, VAL, 0x11223344,
     (1 << 64) - 1, VAL),                                          # movd %edx,%xmm8
    ("66410f6ec2", 0x9ABCDEF0, VAL, 0, (1 << 64) - 1, VAL),        # movd %r10d,%xmm0
]
# Bare MMX / F3 0F 6E stays rejected, and so does any F2 form: the prefix
# loop consumes only 66/2E/F3, so 66+F2 and F3+F2 (either order) fault as
# unsupported opcode 0xf2 rather than decoding as MOVD/MOVQ.
REJECTS = ["0f6eca", "0f7ed0", "f30f6eca",
           "66f20f6eca", "f2660f6eca", "f3f20f7ec1", "f2f30f7ec1"]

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
VAL = {val}; X2 = {x2}
for hx in {cases!r}:
    code = bytes.fromhex(hx) + b'\\xc3' + b'\\x90' * 12
    class Img:
        cache = {{}}
        reloc = {{}}
        def read(self, va, n, c=code):
            return c[va - 0x1000:va - 0x1000 + n].ljust(n, b'\\x90')
    try:
        mach = m.Machine(Img(), set(), {{}}, {{}}, set())
        mach.poke({mem}, VAL.to_bytes(16, 'little') + b'\\x00' * 16)
        mach.regs[1] = {mem}
        mach.regs[2] = {rdx}
        mach.regs[10] = 0x123456789abcdef0
        mach.regs[0] = (1 << 64) - 1
        mach.xmm[0] = VAL ^ 0xff
        mach.xmm[1] = VAL
        mach.xmm[2] = X2
        mach.run(0x1000)
        print(hx, hex(mach.xmm[0]), hex(mach.xmm[1]), hex(mach.xmm[8]),
              hex(mach.regs[0]),
              hex(int.from_bytes(mach.peek({mem}, 16), 'little')))
    except Exception as e:
        print(hx, 'ERR', e)
"""


def run_tool(mod, cases):
    out = subprocess.run(
        [sys.executable, "-c", SNIPPET.format(
            tools=str(ROOT / "tools"), mod=mod, val=VAL, x2=X2,
            mem=MEM, rdx=RDX, cases=cases)],
        capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return [line.split() for line in out.stdout.strip().splitlines()]


class MovdMovqTest(unittest.TestCase):
    def test_movd_movq_both_tools(self):
        cases = [hx for hx, *_ in CASES]
        for mod in TOOLS:
            rows = run_tool(mod, cases)
            self.assertEqual(len(rows), len(CASES), mod)
            for row, (hx, x0, x1, x8, rax, mem) in zip(rows, CASES):
                self.assertEqual(
                    row, [hx, hex(x0), hex(x1), hex(x8), hex(rax), hex(mem)],
                    f"{mod} {hx}")

    def test_rejects_both_tools(self):
        for mod in TOOLS:
            rows = run_tool(mod, REJECTS)
            for row, hx in zip(rows, REJECTS):
                self.assertEqual(row[:2], [hx, "ERR"], f"{mod} {hx}")


if __name__ == "__main__":
    unittest.main()
