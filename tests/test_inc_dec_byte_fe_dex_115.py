"""INC/DEC r/m8 (FE /0, FE /1) must execute in both dex tools (#115).

Both evaluators decoded the FF /0 sibling (``ff c0`` is ``inc %eax``)
but rejected the byte forms as unsupported, although ``fe c0`` is
``inc %al``, ``fe c8`` is ``dec %al``, ``41 fe c0`` is ``inc %r8b``
and ``40 fe c7`` is ``inc %dil``.  The operand is one byte (66h and
REX.W do not widen it), the upper register bits are preserved, ZF
follows the byte result and CF is preserved.  Each tool runs in its
own subprocess.
"""
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS = ("dex_kind_state_codec_115", "dex_registry_entry_stages_115")
# (hex, reg, before) -> (after, zf); CF starts True and must stay True.
CASES = [
    ("fec0", 0, 0x11111111222222FF),   # inc al: wraps to 0
    ("fec8", 0, 0x1111111122222200),   # dec al: wraps to 0xff
    ("fec1", 1, 0x333333334444447F),   # inc cl
    ("41fec0", 8, 0x55555555666666FF), # inc r8b (REX.B)
    ("41fec8", 8, 0x5555555566666601), # dec r8b -> 0
    ("40fec7", 7, 0x7777777788888800), # inc dil (bare REX, not bh)
    ("66fec0", 0, 0x1111111122222201), # 66h does not widen inc al
    ("48fec8", 0, 0x1111111122222201), # REX.W does not widen dec al
    ("ffc0", 0, 0x11111111FFFFFFFF),   # sibling inc eax, already worked
]
WANT = [
    (0x1111111122222200, True),
    (0x11111111222222FF, False),
    (0x3333333344444480, False),
    (0x5555555566666600, True),
    (0x5555555566666600, True),
    (0x7777777788888801, False),
    (0x1111111122222202, False),
    (0x1111111122222200, True),
    (0x0000000000000000, True),
]
SNIPPET = """
import sys
sys.path.insert(0, {tools!r})
import {mod} as m
class Img:
    def __init__(self, code):
        self.code, self.cache, self.reloc = code, {{}}, {{}}
    def read(self, va, n):
        return self.code[va - 0x1000:va - 0x1000 + n].ljust(n, b"\\x90")
for hx, reg, before in {cases!r}:
    code = bytes.fromhex(hx) + b"\\xc3" + b"\\x90" * 14
    try:
        if hasattr(m, "RETURN_SENTINEL"):
            mach = m.Machine(Img(code), {{}})
        else:
            mach = m.Machine(Img(code), set(), {{}}, {{}}, set())
        mach.regs[reg] = before
        mach.cf = True
        mach.run(0x1000)
        print(hx, hex(mach.regs[reg]), mach.zf, mach.cf)
    except Exception as e:
        print(hx, "ERR", e)
"""


def run(mod):
    code = SNIPPET.format(tools=str(ROOT / "tools"), mod=mod, cases=CASES)
    out = subprocess.run([sys.executable, "-c", code], capture_output=True,
                         text=True, check=True)
    return [line.split() for line in out.stdout.splitlines()]


class IncDecByteFeTest(unittest.TestCase):
    def test_both_tools(self):
        for mod in TOOLS:
            with self.subTest(mod=mod):
                rows = run(mod)
                self.assertEqual(len(rows), len(CASES))
                for row, (after, zf) in zip(rows, WANT):
                    self.assertEqual(row[1:], [hex(after), str(zf), "True"])


if __name__ == "__main__":
    unittest.main()
