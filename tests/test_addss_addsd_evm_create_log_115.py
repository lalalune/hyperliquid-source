"""ADDSS (F3 0F 58) / ADDSD (F2 0F 58) must execute in both EVM tools (#115).

Both evaluators executed the scalar-move siblings ``f3 0f 10 c1``
(movss %xmm1,%xmm0) and ``f2 0f 10 c1`` (movsd %xmm1,%xmm0) but
rejected ``f3 0f 58 c1`` (addss %xmm1,%xmm0) and ``f2 0f 58 c1``
(addsd %xmm1,%xmm0) as unsupported opcode 0xf58.  The fix decodes
0F 58 with a ModRM and, for the F3/F2 scalar forms only, adds the
low single/double of the source to the low single/double of the
destination, preserving the remaining destination bytes and flags.
Packed ADDPS/ADDPD stay unsupported.  Each tool runs in its own
subprocess.
"""
import pathlib
import struct
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS = ("evm_create_opcodes_115", "evm_log_opcodes_115")
HI = 0xAABBCCDDEEFF0011 << 64
MID = 0x11223344 << 32


def f32(x):
    return struct.unpack("<I", struct.pack("<f", x))[0]


def f64(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]


# (hex, xmm0, xmm1, xmm8, mem64, expected xmm0, expected xmm8)
# rcx points at mem64; flags preset cf=zf=of=True, sf=pf=False and
# must survive every case.
CASES = [
    ("f30f58c1", HI | MID | f32(1.5), f32(2.25), 0, 0, HI | MID | f32(3.75), 0),   # addss
    ("f30f58c1", HI | MID | f32(-1.5), f32(1.5), 0, 0, HI | MID | f32(0.0), 0),
    ("f30f58c1", HI | MID | f32(1e20), f32(1.0), 0, 0, HI | MID | f32(1e20), 0),  # rounds away
    ("f30f5801", HI | MID | f32(1.5), 0, 0, f32(2.5), HI | MID | f32(4.0), 0),    # addss (%rcx)
    ("f20f58c1", HI | f64(1.5), f64(2.25), 0, 0, HI | f64(3.75), 0),              # addsd
    ("f20f58c1", HI | f64(-0.1), f64(0.1), 0, 0, HI | f64(0.0), 0),
    ("f20f5801", HI | f64(1.5), 0, 0, f64(2.5), HI | f64(4.0), 0),                # addsd (%rcx)
    ("f20f58c1", HI | f64(float("inf")), f64(1.0), 0, 0, HI | f64(float("inf")), 0),
    ("f3440f58c1", 0, f32(2.25), HI | MID | f32(1.5), 0, 0, HI | MID | f32(3.75)),  # addss %xmm1,%xmm8
    ("f2410f58c0", HI | f64(1.5), 0, f64(2.25), 0, HI | f64(3.75), f64(2.25)),      # addsd %xmm8,%xmm0
    ("f30f10c1", HI | MID | f32(1.5), f32(2.25), 0, 0, HI | MID | f32(2.25), 0),   # sibling movss
    ("f20f10c1", HI | f64(1.5), f64(2.25), 0, 0, HI | f64(2.25), 0),               # sibling movsd
]
SNIPPET = """
import sys
sys.path.insert(0, {tools!r})
import {mod} as m
for hx, xmm0, xmm1, xmm8, mem64 in {cases!r}:
    code = bytes.fromhex(hx) + b"\\x90" * 13
    class Img:
        def code(self, va, n, c=code):
            return c[:n]
    mach = m.Machine(Img())
    mem = m.STACK_TOP - 0x200
    mach.store(mem, 8, mem64)
    mach.regs[1] = mem
    mach.xmm[0] = xmm0
    mach.xmm[1] = xmm1
    mach.xmm[8] = xmm8
    mach.cf = mach.zf = mach.of = True
    mach.sf = mach.pf = False
    mach.step(0x1000)
    print(hx, hex(mach.xmm[0]), hex(mach.xmm[8]),
          mach.cf, mach.zf, mach.of, mach.sf, mach.pf)
"""


class AddssAddsdTest(unittest.TestCase):
    def test_addss_addsd_both_tools(self):
        cases = [(hx, x0, x1, x8, mem) for hx, x0, x1, x8, mem, _, _ in CASES]
        for mod in TOOLS:
            out = subprocess.run(
                [sys.executable, "-c",
                 SNIPPET.format(tools=str(ROOT / "tools"), mod=mod, cases=cases)],
                capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, mod + out.stderr)
            lines = out.stdout.strip().splitlines()
            self.assertEqual(len(lines), len(CASES), mod)
            for line, (hx, *_rest, exp0, exp8) in zip(lines, CASES):
                got = line.split()
                self.assertEqual(got[0], hx, mod)
                self.assertEqual(int(got[1], 16), exp0, (mod, hx))
                self.assertEqual(int(got[2], 16), exp8, (mod, hx))
                self.assertEqual(got[3:], ["True", "True", "True", "False", "False"], (mod, hx))


if __name__ == "__main__":
    unittest.main()
