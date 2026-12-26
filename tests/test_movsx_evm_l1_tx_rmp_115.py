"""MOVSX r, r/m8 (0F BE) / r/m16 (0F BF) must execute in both EVM tools (#115).

Both evaluators executed the zero-extending siblings ``0f b6 c1``
(movzbl %cl,%eax) and ``0f b7 c1`` (movzwl %cx,%eax) but rejected
the sign-extending pair ``0f be c1`` (movsbl %cl,%eax) and
``0f bf c1`` (movswl %cx,%eax) as unsupported opcodes.  The fix
decodes 0F BE/BF with the same ModRM shape as 0F B6/B7 and
sign-extends the byte/word source to the destination operand size
(16 with 66h, preserving the upper bits; 32 by default, zeroing
them; 64 with REX.W).  Flags are unchanged.  Each tool runs in
its own subprocess.
"""
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS = ("evm_l1_to_evm_transfer_115", "evm_tx_rmp_structs_115")
# (hex, rax, rcx, r8, mem_word, expected rax, expected rsp, expected r8)
# rcx == -1 means rcx points at the memory word; flags preset
# cf=zf=of=True, sf=pf=False and must survive every case.
CASES = [
    ("0fbec1", 0x1122334455667788, 0x7F, 0, 0, 0x7F, None, 0),          # movsbl %cl,%eax
    ("0fbec1", 0x1122334455667788, 0x80, 0, 0, 0xFFFFFF80, None, 0),
    ("0fbfc1", 0x1122334455667788, 0x7FFF, 0, 0, 0x7FFF, None, 0),      # movswl %cx,%eax
    ("0fbfc1", 0x1122334455667788, 0x80FF, 0, 0, 0xFFFF80FF, None, 0),
    ("480fbec1", 0, 0x80, 0, 0, 0xFFFFFFFFFFFFFF80, None, 0),            # movsbq %cl,%rax
    ("480fbfc1", 0, 0x8001, 0, 0, 0xFFFFFFFFFFFF8001, None, 0),          # movswq %cx,%rax
    ("660fbec1", 0x1122334455667788, 0x80, 0, 0, 0x112233445566FF80, None, 0),  # movsbw, upper kept
    ("660fbfc1", 0x1122334455667788, 0x8001, 0, 0, 0x1122334455668001, None, 0),
    ("0fbe01", 0, -1, 0, 0x0081, 0xFFFFFF81, None, 0),                   # movsbl (%rcx),%eax
    ("0fbf01", 0, -1, 0, 0x8001, 0xFFFF8001, None, 0),                   # movswl (%rcx),%eax
    ("410fbec0", 0, 0, 0x80, 0, 0xFFFFFF80, None, 0x80),                 # movsbl %r8b,%eax
    ("440fbec1", 0, 0x80, 0x1122334455667788, 0, 0, None, 0xFFFFFF80),   # movsbl %cl,%r8d
    ("400fbee0", 0x80, 0, 0, 0, 0x80, 0xFFFFFF80, 0),                    # movsbl %al,%esp (REX)
    ("0fb6c1", 0x1122334455667788, 0x80FF, 0, 0, 0xFF, None, 0),         # sibling, already worked
    ("0fb7c1", 0x1122334455667788, 0x80FF, 0, 0, 0x80FF, None, 0),       # sibling, already worked
]
SNIPPET = """
import sys
sys.path.insert(0, {tools!r})
import {mod} as m
for hx, rax, rcx, r8, mem_word in {cases!r}:
    code = bytes.fromhex(hx) + b"\\x90" * 13
    class Img:
        def code(self, va, n, c=code):
            return c[:n]
    mach = m.Machine(Img())
    mem = m.STACK_TOP - 0x200
    mach.store(mem, 2, mem_word)
    mach.regs[0] = rax
    mach.regs[1] = mem if rcx == -1 else rcx
    mach.regs[8] = r8
    mach.cf = mach.zf = mach.of = True
    mach.sf = mach.pf = False
    mach.step(0x1000)
    print(hx, hex(mach.regs[0]), hex(mach.regs[4]), hex(mach.regs[8]),
          mach.cf, mach.zf, mach.of, mach.sf, mach.pf)
"""


class MovsxTest(unittest.TestCase):
    def test_movsx_both_tools(self):
        cases = [(hx, rax, rcx, r8, mem) for hx, rax, rcx, r8, mem, *_ in CASES]
        for mod in TOOLS:
            out = subprocess.run(
                [sys.executable, "-c",
                 SNIPPET.format(tools=str(ROOT / "tools"), mod=mod, cases=cases)],
                capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, f"{mod}: {out.stderr}")
            rows = [line.split() for line in out.stdout.strip().splitlines()]
            self.assertEqual(len(rows), len(CASES), mod)
            for row, (hx, *_rest, want_rax, want_rsp, want_r8) in zip(rows, CASES):
                self.assertEqual(row[0], hx, mod)
                self.assertEqual(int(row[1], 16), want_rax, f"{mod} {hx} rax")
                if want_rsp is not None:
                    self.assertEqual(int(row[2], 16), want_rsp, f"{mod} {hx} rsp")
                self.assertEqual(int(row[3], 16), want_r8, f"{mod} {hx} r8")
                self.assertEqual(row[4:], ["True", "True", "True", "False", "False"],
                                 f"{mod} {hx} flags")


if __name__ == "__main__":
    unittest.main()
