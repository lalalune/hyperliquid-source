"""LZCNT (F3 0F BD) in both dex-registry tools (#115).

Both evaluators decoded and executed the sibling ``f3 0f bc c1``
(tzcnt %ecx,%eax) in register and memory forms, but its F3-prefixed
sibling LZCNT was not modelled at all: ``f3 0f bd c1`` (lzcnt
%ecx,%eax), the REX.W and memory forms all raised "unsupported
opcode 0xfbd".  The fix adds the identical lzcnt arm to both tools:
the count is taken within the operand size (16/32/64), a zero source
yields the operand width with CF set, a result of zero sets ZF, PF/OF
are undefined exactly as for tzcnt, and the unprefixed 0F BD (BSR)
and 0F BC (BSF) stay rejected.  Each tool runs in its own subprocess
with stubbed shared imports.
"""
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS = ("dex_registry_entry_stages_115", "dex_registry_stage_writers_115")
MEM = 0x10000000
PRESET = 0x1122334455667788

# (hex, rcx, r9, mem64, expected rax, r8, zf, cf)
CASES = [
    ("f30fbcc1", 0x10, 0, 0, 4, 0, False, False),              # sibling tzcnt
    ("f30fbdc1", 0x10, 0, 0, 27, 0, False, False),             # lzcnt %ecx,%eax
    ("f3480fbdc1", 0x10, 0, 0, 59, 0, False, False),           # lzcnt %rcx,%rax
    ("f3660fbdc1", 0x10, 0, 0, (PRESET & ~0xFFFF) | 11, 0, False, False),
    ("f30fbd01", MEM, 0, 0x10, 27, 0, False, False),           # lzcnt (%rcx),%eax
    ("f3480fbd01", MEM, 0, 1 << 63, 0, 0, True, False),        # lzcnt (%rcx),%rax
    ("f30fbdc1", 0, 0, 0, 32, 0, False, True),                 # zero source: CF
    ("f3480fbdc1", 0, 0, 0, 64, 0, False, True),               # zero source 64-bit
    ("f30fbdc1", 0x80000000, 0, 0, 0, 0, True, False),         # MSB set: ZF
    ("f3440fbdc1", 0x10, 0, 0, PRESET, 27, False, False),      # lzcnt %ecx,%r8d
    ("f3410fbdc1", 0, 0x10, 0, 27, 0, False, False),           # lzcnt %r9d,%eax
]
REJECTS = ["0fbdc1", "0fbcc1"]  # BSR / BSF without F3 stay unmodelled

SNIPPET = """
import sys, types
sys.path.insert(0, {tools!r})
for name in ('elf_index', 'fde_extents'):
    sys.modules[name] = types.ModuleType(name)
eng = types.ModuleType('hip3_subrecord_helpers_115')
class Reject(Exception): pass
eng.Reject = Reject; eng.Image = object; eng.TARGET = 'x'; eng.SHA115 = 'y'
eng.sx = lambda v, b: v - (1 << b) if v >> (b - 1) else v
sys.modules['hip3_subrecord_helpers_115'] = eng
import {mod} as m
MEM = {mem}
for hx, rcx, r9, mem64 in {cases!r}:
    code = bytes.fromhex(hx) + b'\\xc3' + b'\\x90' * 12
    class Img:
        cache = {{}}; reloc = {{}}
        def read(self, va, n):
            return (code + b'\\x90' * 16)[va - 0x1000:va - 0x1000 + n]
    try:
        mach = m.Machine(Img(), set(), {{}}, {{}}, set())
        mach.store(MEM, mem64, 8)
        mach.regs[0] = {preset}; mach.regs[1] = rcx; mach.regs[9] = r9
        mach.run(0x1000)
        print(hx, hex(mach.regs[0]), hex(mach.regs[8]), mach.zf, mach.cf)
    except Exception as e:
        print(hx, 'ERR', e)
"""


def run_tool(mod, cases):
    out = subprocess.run(
        [sys.executable, "-c", SNIPPET.format(
            tools=str(ROOT / "tools"), mod=mod, mem=MEM, preset=PRESET,
            cases=cases)],
        capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return [line.split() for line in out.stdout.strip().splitlines()]


class LzcntDexRegistryTest(unittest.TestCase):
    def test_cases(self):
        for mod in TOOLS:
            rows = run_tool(mod, [(hx, rcx, r9, mem64)
                                  for hx, rcx, r9, mem64, *_ in CASES])
            self.assertEqual(len(rows), len(CASES), (mod, rows))
            for row, (hx, _rcx, _r9, _mem, rax, r8, zf, cf) in zip(rows, CASES):
                self.assertEqual(
                    row, [hx, hex(rax), hex(r8), str(zf), str(cf)], mod)

    def test_rejects(self):
        for mod in TOOLS:
            rows = run_tool(mod, [(hx, 0x10, 0, 0) for hx in REJECTS])
            self.assertEqual(len(rows), len(REJECTS), (mod, rows))
            for row in rows:
                self.assertEqual(row[1], "ERR", (mod, row))


if __name__ == "__main__":
    unittest.main()
