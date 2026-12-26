"""PSLLDQ/PSRLDQ/PSLLQ (66 0F 73 /7,/3,/6) in both funding tools (#115).

Both evaluators decoded and executed the sibling ``66 0f 73 d1 02``
(psrlq $2,%xmm1), but the rest of the 66 0F 73 group was rejected as
"unsupported vector shift": ``66 0f 73 d9 02`` (psrldq $2,%xmm1),
``66 0f 73 f9 02`` (pslldq $2,%xmm1) and ``66 0f 73 f1 02``
(psllq $2,%xmm1) all failed in both tools (encodings confirmed with
objdump).  The fix completes the group in both tools: psllq shifts
each 64-bit lane left (count >= 64 zeroes the lane), pslldq/psrldq
shift the whole 128-bit register by whole bytes (count > 15 zeroes
it), flags are untouched, and the bare/F2/F3, reserved /0,/1,/4,/5
and memory forms stay rejected.  Each tool runs in its own subprocess
with stubbed shared imports.
"""
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS = ("funding_premium115", "funding_rate115")
VAL = int.from_bytes(bytes(range(16)), "little")
MASK64 = (1 << 64) - 1
MASK128 = (1 << 128) - 1


def lane_left(v, n):
    return (((v & MASK64) << n) & MASK64) | ((((v >> 64) << n) & MASK64) << 64)


def lane_right(v, n):
    return ((v & MASK64) >> n) | (((v >> 64) >> n) << 64)


# (hex, expected xmm1, expected xmm8)
CASES = [
    ("660f73d102", lane_right(VAL, 2), VAL),          # sibling psrlq $2
    ("660f73d902", VAL >> 16, VAL),                   # psrldq $2
    ("660f73f902", (VAL << 16) & MASK128, VAL),       # pslldq $2
    ("660f73f102", lane_left(VAL, 2), VAL),           # psllq $2
    ("660f73d900", VAL, VAL),                         # psrldq $0
    ("660f73f900", VAL, VAL),                         # pslldq $0
    ("660f73d90f", VAL >> 120, VAL),                  # psrldq $15
    ("660f73f90f", (VAL << 120) & MASK128, VAL),      # pslldq $15
    ("660f73d910", 0, VAL),                           # psrldq $16: zero
    ("660f73f910", 0, VAL),                           # pslldq $16: zero
    ("660f73d9ff", 0, VAL),                           # psrldq $255: zero
    ("660f73f1ff", 0, VAL),                           # psllq $255: zero lanes
    ("660f73f140", 0, VAL),                           # psllq $64: zero lanes
    ("660f73f13f", lane_left(VAL, 63), VAL),          # psllq $63
    ("66410f73f801", VAL, (VAL << 8) & MASK128),    # pslldq $1,%xmm8
]
REJECTS = [
    "0f73d902",        # no 66 prefix
    "f20f73d902",      # F2 prefix
    "f30f73d902",      # F3 prefix
    "660f73c902",      # /1 reserved
    "660f73e902",      # /5 reserved
    "660f731902",      # memory operand
]

SNIPPET = """
import sys, types
sys.path.insert(0, {tools!r})
for name in ('elf_index', 'fde_extents'):
    sys.modules[name] = types.ModuleType(name)
sys.modules['elf_index'].sections = lambda b: []
sys.modules['fde_extents'].eh_frame_records = lambda b, s: (None, {{}})
import {mod} as m
VAL = {val}
for hx in {cases!r}:
    code = bytes.fromhex(hx) + b'\\xc3' + b'\\x90' * 12
    class Img:
        blob = code + b'\\x90' * 16
        def offset(self, va):
            return va - 0x1000
    try:
        mach = m.Machine(Img())
        mach.xmm[1] = VAL
        mach.xmm[8] = VAL
        mach.cf = mach.zf = True
        mach.run(0x1000, {{}})
        print(hx, hex(mach.xmm[1]), hex(mach.xmm[8]), mach.cf, mach.zf)
    except Exception as e:
        print(hx, 'ERR', e)
"""


def run_tool(mod, cases):
    out = subprocess.run(
        [sys.executable, "-c", SNIPPET.format(
            tools=str(ROOT / "tools"), mod=mod, val=VAL, cases=cases)],
        capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return [line.split() for line in out.stdout.strip().splitlines()]


class PslldqPsrldqPsllqFundingTest(unittest.TestCase):
    def test_cases(self):
        for mod in TOOLS:
            rows = run_tool(mod, [hx for hx, *_ in CASES])
            self.assertEqual(len(rows), len(CASES), (mod, rows))
            for row, (hx, xmm1, xmm8) in zip(rows, CASES):
                self.assertEqual(
                    row, [hx, hex(xmm1), hex(xmm8), "True", "True"], mod)

    def test_rejects(self):
        for mod in TOOLS:
            rows = run_tool(mod, REJECTS)
            self.assertEqual(len(rows), len(REJECTS), (mod, rows))
            for row in rows:
                self.assertEqual(row[1], "ERR", (mod, row))


if __name__ == "__main__":
    unittest.main()
