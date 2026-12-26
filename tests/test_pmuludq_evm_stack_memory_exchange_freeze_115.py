import pathlib
import struct
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_stack_memory_opcodes_115 as stack  # noqa: E402
import exchange_freeze_115 as freeze  # noqa: E402

DEST = struct.pack("<QQ", 0xDEADBEEF_FFFFFFFF, 0x12345678_80000000)
SRC = struct.pack("<QQ", 0x0BADF00D_FFFFFFFF, 0xFFFFFFFF_00000002)
WANT = struct.pack("<QQ", 0xFFFFFFFE_00000001, 0x00000001_00000000)


def run_stack(code, xmm, mem_at=None, mem=b"", regs=None):
    """Drive the stack/memory Machine.step on one instruction."""
    data = bytes(code) + b"\x90" * 16
    m = stack.Machine.__new__(stack.Machine)
    m.image = types.SimpleNamespace(code=lambda va, n: data[:n])
    m.override, m.cache = {}, {}
    m.regs = [0] * 16
    for reg, value in (regs or {}).items():
        m.regs[reg] = value
    m.xmm = [int.from_bytes(x, "little") if x else 0 for x in xmm]
    m.xmm += [0] * (16 - len(m.xmm))
    m.zf = m.sf = m.cf = m.pf = True
    buf = bytearray(0x1000)
    if mem_at is not None:
        buf[mem_at - 0x2000:mem_at - 0x2000 + len(mem)] = mem
    m.regions = [(0x2000, 0x3000, buf)]
    m.words, m.writes = {}, set()
    return m, m.step(0x1000)


def run_freeze(code, xmm, mem_at=None, mem=b"", regs=None):
    """Drive the exchange-freeze Machine.two_byte on one instruction."""
    data = bytes(code) + b"\x90" * 16
    m = freeze.Machine.__new__(freeze.Machine)
    m.image = types.SimpleNamespace(data=data, read_only=lambda va: None)
    m.case = freeze.CASES[0]
    m.regs = [0] * 16
    m.known = [(1 << 64) - 1] * 16
    for reg, value in (regs or {}).items():
        m.regs[reg] = value
    m.mem = {mem_at + i: b for i, b in enumerate(mem)} if mem_at else {}
    m.xmm = list(xmm) + [None] * (16 - len(xmm))
    m.flags = [True, False, True, False, True]
    m.pc = 0x1000
    insn = freeze.cpu.decode(data, 0, 0x1000)
    m.two_byte(insn, insn.key, 16, (insn.rex & 4) << 1, 0x1000)
    return m, insn


class PmuludqTests(unittest.TestCase):
    def test_register_form_unsigned_low_dwords(self):
        # 66 0f f4 c1: pmuludq xmm0, xmm1; high dwords ignored.
        m, nxt = run_stack(b"\x66\x0f\xf4\xc1", [DEST, SRC])
        self.assertEqual(nxt, 0x1004)
        self.assertEqual(m.xmm[0], int.from_bytes(WANT, "little"))
        self.assertEqual(m.xmm[1], int.from_bytes(SRC, "little"))
        self.assertTrue(m.zf and m.sf and m.cf and m.pf)

        m, insn = run_freeze(b"\x66\x0f\xf4\xc1", [DEST, SRC])
        self.assertEqual(insn.size, 4)
        self.assertEqual(m.xmm[0], WANT)
        self.assertEqual(m.xmm[1], SRC)
        self.assertEqual(m.flags, [True, False, True, False, True])

    def test_memory_form_aligned(self):
        # 66 0f f4 00: pmuludq xmm0, [rax]
        m, _ = run_stack(b"\x66\x0f\xf4\x00", [DEST],
                         mem_at=0x2000, mem=SRC, regs={0: 0x2000})
        self.assertEqual(m.xmm[0], int.from_bytes(WANT, "little"))

        # The freeze prelude only reads its bounds-checked fields;
        # the stack field at cpu.STACK is one of them.
        at = freeze.cpu.STACK
        m, _ = run_freeze(b"\x66\x0f\xf4\x00", [DEST],
                          mem_at=at, mem=SRC, regs={0: at})
        self.assertEqual(m.xmm[0], WANT)

    def test_memory_form_unaligned_faults(self):
        with self.assertRaises(stack.ToolError):
            run_stack(b"\x66\x0f\xf4\x00", [DEST],
                      mem_at=0x2008, mem=SRC, regs={0: 0x2008})
        at = freeze.cpu.STACK + 8
        with self.assertRaises(freeze.cpu.ToolError):
            run_freeze(b"\x66\x0f\xf4\x00", [DEST],
                       mem_at=at, mem=SRC, regs={0: at})

    def test_rex_r_destination(self):
        # 66 44 0f f4 c1: pmuludq xmm8, xmm1
        xmm = [None] * 9
        xmm[1], xmm[8] = SRC, DEST
        m, _ = run_stack(b"\x66\x44\x0f\xf4\xc1", xmm)
        self.assertEqual(m.xmm[8], int.from_bytes(WANT, "little"))
        m, _ = run_freeze(b"\x66\x44\x0f\xf4\xc1", xmm)
        self.assertEqual(m.xmm[8], WANT)

    def test_unknown_source_freeze(self):
        m, _ = run_freeze(b"\x66\x0f\xf4\xc1", [DEST, None])
        self.assertIsNone(m.xmm[0])

    def test_mmx_and_rep_forms_refused(self):
        # 0f f4 c1 is the MMX form; f2/f3 is the mandatory prefix.
        for code in (b"\x0f\xf4\xc1", b"\xf2\x66\x0f\xf4\xc1",
                     b"\x66\xf3\x0f\xf4\xc1"):
            with self.subTest(code=code.hex()):
                with self.assertRaises(stack.ToolError):
                    run_stack(code, [DEST, SRC])
                with self.assertRaises(freeze.cpu.ToolError):
                    run_freeze(code, [DEST, SRC])


if __name__ == "__main__":
    unittest.main()
