"""PCMPGTB/W/D (66 0F 64/65/66) must execute in both EVM codec tools (#115).

Both evaluators executed the equality sibling ``66 0f 74 c1``
(``pcmpeqb %xmm1,%xmm0``) but rejected the signed greater-than
siblings ``66 0f 64 c1`` / ``66 0f 65 c1`` / ``66 0f 66 c1``
(``pcmpgtb/w/d %xmm1,%xmm0``) as unsupported opcodes.  Each lane is
compared as a signed integer and set to all-ones iff the destination
lane is strictly greater; equal lanes and the signed extremes
(INT_MIN vs INT_MAX) must not wrap into an unsigned verdict.  The
unprefixed MMX forms and F2/F3 forms stay rejected, a misaligned
m128 source faults like PMULHUW's, and flags are untouched.  Each
tool runs in its own subprocess.
"""
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS = ("evm_call_outcome_codec_115", "evm_tx_type_name_codec_115")


def pack(lanes, bits):
    return sum((lane & ((1 << bits) - 1)) << (bits * k)
               for k, lane in enumerate(lanes))


# (hex, destination xmm, a, b, expected destination value)
CASES = [
    # pcmpgtb: 127>-128.. signed edges, equal lanes clear
    ("660f64c1", 0,
     pack([0x7f, 0x80, 0x00, 0xff, 0x01, 0xfe] + [0x00] * 10, 8),
     pack([0x7e, 0x7f, 0x00, 0x01, 0x01, 0xff] + [0xff] * 10, 8),
     pack([0xff] + [0x00] * 5 + [0xff] * 10, 8)),
    # pcmpgtw: INT16_MAX > ..., INT16_MIN not > INT16_MAX, -32767 > -32768
    ("660f65c1", 0,
     pack([0x7fff, 0x8000, 0x0000, 0xffff, 0x0001, 0xfffe, 0x1234, 0x8001], 16),
     pack([0x7ffe, 0x7fff, 0x0000, 0x0001, 0x0001, 0xffff, 0x1233, 0x8000], 16),
     pack([0xffff, 0, 0, 0, 0, 0, 0xffff, 0xffff], 16)),
    # pcmpgtd
    ("660f66c1", 0,
     pack([0x7fffffff, 0x80000000, 0x00000000, 0xffffffff], 32),
     pack([0x7ffffffe, 0x7fffffff, 0x00000000, 0x00000001], 32),
     pack([0xffffffff, 0, 0, 0], 32)),
    # pcmpgtd xmm0, [rax] with an aligned m128 source (b stored at rax)
    ("660f6600", 0,
     pack([0x00000005, 0xfffffffe, 0x80000000, 0x7fffffff], 32),
     pack([0x00000004, 0xffffffff, 0x7fffffff, 0x80000000], 32),
     pack([0xffffffff, 0, 0, 0xffffffff], 32)),
    # pcmpgtb xmm8, xmm9 (REX.R + REX.B)
    ("66450f64c1", 8,
     pack([0x02] * 16, 8), pack([0x01] * 16, 8), (1 << 128) - 1),
    # sibling pcmpeqb still works
    ("660f74c1", 0,
     pack([0x01, 0x02] + [0x00] * 14, 8),
     pack([0x01, 0x03] + [0x00] * 14, 8),
     pack([0xff, 0x00] + [0xff] * 14, 8)),
]
REJECTS = ["0f64c1", "f3660f64c1", "f2660f64c1", "660f6600"]  # last: rax+1

SNIPPET = """
import sys
sys.path.insert(0, {tools!r})
import {mod} as m

class Img:
    def __init__(self, code):
        self.code = code + b"\\xc3" + b"\\x90" * 16
        self.cache = {{}}
    def read(self, va, n):
        return self.code[va - 0x1000:va - 0x1000 + n]

for hx, dst, a, b, _want in {cases!r}:
    mach = m.Machine(Img(bytes.fromhex(hx)), {{}})
    mach.xmm[dst] = a
    mach.xmm[9 if dst == 8 else 1] = b
    mach.regs[0] = 0x10000000
    mach.store(0x10000000, b, 16)
    mach.cf = mach.zf = True
    try:
        mach.run(0x1000)
        print(hx, hex(mach.xmm[dst]), mach.cf, mach.zf)
    except Exception as e:
        print(hx, "ERR", e)
for hx in {rejects!r}:
    mach = m.Machine(Img(bytes.fromhex(hx)), {{}})
    mach.regs[0] = 0x10000001
    mach.store(0x10000001, 0, 16)
    try:
        mach.run(0x1000)
        print(hx, "ACCEPTED", hex(mach.xmm[0]))
    except Exception as e:
        print(hx, "ERR", e)
"""


def run(mod):
    code = SNIPPET.format(tools=str(ROOT / "tools"), mod=mod,
                          cases=CASES, rejects=REJECTS)
    out = subprocess.run([sys.executable, "-c", code], capture_output=True,
                         text=True, check=True)
    return [line.split() for line in out.stdout.splitlines()]


class PcmpgtEvmCallTxTest(unittest.TestCase):
    def test_both_tools(self):
        for mod in TOOLS:
            with self.subTest(mod=mod):
                rows = run(mod)
                self.assertEqual(len(rows), len(CASES) + len(REJECTS))
                for row, (hx, _dst, _a, _b, want) in zip(rows, CASES):
                    self.assertEqual(row, [hx, hex(want), "True", "True"])
                for row, hx in zip(rows[len(CASES):], REJECTS):
                    self.assertEqual(row[:2], [hx, "ERR"])


if __name__ == "__main__":
    unittest.main()
