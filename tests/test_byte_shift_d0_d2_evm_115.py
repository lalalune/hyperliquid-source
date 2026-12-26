"""Byte shifts D0 (by 1) / D2 (by CL) must execute in both EVM tools (#115).

Both evaluators executed the siblings ``c0 e0 01`` (shl $1,%al),
``d1 e0`` (shl $1,%eax) and ``d3 e0`` (shl %cl,%eax) but rejected
``d0 e0`` (shl $1,%al) and ``d2 e0`` (shl %cl,%al) as unsupported
opcodes.  D0 joins the C0/C1/D1 shift arm at byte width with count 1;
D2 joins the D3 by-CL arm at byte width (count masked to 5 bits,
count 0 leaves flags unchanged).  Upper register bits are preserved.
Each tool runs in its own subprocess.
"""
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS = ("evm_block_header_vec_115", "evm_l1_transfer_json_115")
# (hex, rax, rcx, r8, expected rax, expected r8 low byte, cf, of, zf, sf, mem)
CASES = [
    ("d0e0", 0x1122334455667781, 0, 0, 0x1122334455667702, 0, True, True, False, False, 0x81),
    ("d0c0", 0x81, 0, 0, 0x03, 0, True, True, True, False, 0x81),   # rol $1,%al
    ("d0e8", 0x81, 0, 0, 0x40, 0, True, True, False, False, 0x81),   # shr $1,%al
    ("d0f8", 0x81, 0, 0, 0xC0, 0, True, False, False, True, 0x81),   # sar $1,%al
    ("d2e0", 0x81, 3, 0, 0x08, 0, False, None, False, False, 0x81),   # shl %cl,%al
    ("d2f8", 0x81, 3, 0, 0xF0, 0, False, None, False, True, 0x81),    # sar %cl,%al
    ("d2e8", 0x81, 0, 0, 0x81, 0, True, True, True, False, 0x81),     # shr %cl=0: flags kept
    ("41d0e0", 0, 0, 0x81, 0, 0x02, True, True, False, False, 0x81),  # shl $1,%r8b
    ("d020", -1, 0, 0, -1, 0, True, True, False, False, 0x02),        # shlb $1,(%rax)
    ("c0e001", 0x81, 0, 0, 0x02, 0, True, True, False, False, 0x81),  # sibling, already worked
]
SNIPPET = """
import sys
sys.path.insert(0, {tools!r})
import {mod} as m
for hx, rax, rcx, r8 in {cases!r}:
    code = bytes.fromhex(hx) + b"\\x90" * 14
    class Img:
        def code(self, va, n, c=code):
            return c[:n]
    mach = m.Machine(Img())
    mem = m.STACK_TOP - 0x200
    mach.store(mem, 1, 0x81)
    mach.regs[0] = mem if rax == -1 else rax
    mach.regs[1] = rcx
    mach.regs[8] = r8
    mach.cf = mach.zf = mach.of = True
    mach.sf = False
    mach.step(0x1000)
    print(hx, hex(mach.regs[0]), mach.regs[8] & 0xFF, mach.cf, mach.of,
          mach.zf, mach.sf, hex(mach.load(mem, 1)))
"""


def run(mod):
    code = SNIPPET.format(tools=str(ROOT / "tools"), mod=mod,
                          cases=[c[:4] for c in CASES])
    out = subprocess.run([sys.executable, "-c", code], capture_output=True,
                         text=True, check=True)
    return [line.split() for line in out.stdout.splitlines()]


class ByteShiftD0D2EvmTest(unittest.TestCase):
    def test_both_tools(self):
        for mod in TOOLS:
            with self.subTest(mod=mod):
                rows = run(mod)
                self.assertEqual(len(rows), len(CASES))
                for row, case in zip(rows, CASES):
                    hx, _, _, _, rax, r8, cf, of, zf, sf, mem = case
                    want_rax = "0x7feffffffe00" if rax == -1 else hex(rax)
                    self.assertEqual(row, [hx, want_rax, str(r8), str(cf),
                                           str(of), str(zf), str(sf), hex(mem)])


if __name__ == "__main__":
    unittest.main()
