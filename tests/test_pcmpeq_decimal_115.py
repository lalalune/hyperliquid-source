"""PCMPEQB/W/D (66 0F 74/75/76) must execute in both decimal tools (#115).

Both evaluators executed the sibling ``66 0f 54 c1`` (``andpd
%xmm1,%xmm0``) but rejected the SSE2 lane-compare forms as not
modelled, although ``66 0f 74 c1`` is ``pcmpeqb %xmm1,%xmm0``,
``66 0f 75 c1`` is ``pcmpeqw %xmm1,%xmm0`` and ``66 0f 76 c1`` is
``pcmpeqd %xmm1,%xmm0``.  Each lane becomes all-ones on equality and
zero otherwise; the m128 form faults on a misaligned operand like
the other legacy-SSE forms here.  Each tool runs in its own
subprocess.
"""
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS = ("decimal_amount_scaler_115", "decimal_from_f64_115")
# (hex, destination xmm) with xmm0 = 00..0f, xmm1 = 00 01 09 09 09 05 09 07 08 09 0a 09 0c 0d 0e 0f,
# xmm8 = 00..0f for the REX.R case and zeroed for the REX.B case is
# avoided by ordering: REX.B reads xmm8 = 00..0f against xmm0, so
# every byte lane compares equal.
CASES = [
    ("660f74c1", 0),    # pcmpeqb xmm0, xmm1
    ("660f75c1", 0),    # pcmpeqw xmm0, xmm1
    ("660f76c1", 0),    # pcmpeqd xmm0, xmm1
    ("66440f74c1", 8),  # pcmpeqb xmm8, xmm1 (REX.R)
    ("66410f74c0", 0),  # pcmpeqb xmm0, xmm8 (REX.B)
    ("660f7408", 1),    # pcmpeqb xmm1, [rax] (aligned m128)
    ("660f54c1", 0),    # sibling andpd xmm0, xmm1, already worked
]
WANT = [
    "ffff000000ff00ffffffff00ffffffff",
    "ffff000000000000ffff0000ffffffff",
    "000000000000000000000000ffffffff",
    "ffff000000ff00ffffffff00ffffffff",
    "ffffffffffffffffffffffffffffffff",
    "ffff000000ff00ffffffff00ffffffff",
    "000100010005000708090a090c0d0e0f",
]
SNIPPET = """
import sys
sys.path.insert(0, {tools!r})
import decimal_scaled_u64 as cpu
import {mod} as m
class Img:
    def __init__(self, code):
        self.data, self.cache, self.slots = code, {{}}, {{}}
        self.note_target, self.panic_targets = None, set()
    def fetch(self, va):
        if va not in self.cache:
            self.cache[va] = cpu.decode(self.data, va - 0x1000, va)
        return self.cache[va]
    def read_only(self, va):
        return None
for hx, dest in {cases!r}:
    code = bytes.fromhex(hx) + b"\\xc3" + b"\\x90" * 14
    mach = m.Machine(Img(code))
    mach.pending, mach.touches, mach.stats = {{}}, 0, {{}}
    mach.xmm[0] = bytes(range(16))
    mach.xmm[1] = bytes([0, 1, 9, 9, 9, 5, 9, 7, 8, 9, 10, 9, 12, 13, 14, 15])
    mach.xmm[8] = bytes(range(16))
    mach.set_reg(cpu.RAX, 0x2000)
    for i, byte in enumerate(bytes(range(16))):
        mach.mem[0x2000 + i] = byte
    mach.pc = 0x1000
    try:
        mach.step()
        print(hx, mach.xmm[dest].hex())
    except Exception as e:
        print(hx, "ERR", e)
"""


def run(mod):
    code = SNIPPET.format(tools=str(ROOT / "tools"), mod=mod, cases=CASES)
    out = subprocess.run([sys.executable, "-c", code], capture_output=True,
                         text=True, check=True)
    return [line.split() for line in out.stdout.splitlines()]


class PcmpeqDecimalTest(unittest.TestCase):
    def test_both_tools(self):
        for mod in TOOLS:
            with self.subTest(mod=mod):
                rows = run(mod)
                self.assertEqual(len(rows), len(CASES))
                for row, want in zip(rows, WANT):
                    self.assertEqual(row[1:], [want])


if __name__ == "__main__":
    unittest.main()
