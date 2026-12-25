#!/usr/bin/env python3
"""SSE xorps/movaps prefix+alignment, log pxor, create mov r16,imm16 (#115).

Intel SDM: 0F 57 is XORPS (66: XORPD) and 0F 28/29 MOVAPS (66:
MOVAPD); an F2/F3 prefix is #UD for all of them and their m128 forms
fault on a misaligned operand.  66 0F EF is PXOR xmm; the plain
encoding is the 64-bit MMX form.  66 B8+rw is MOV r16, imm16 and
preserves the upper 48 bits, unlike MOV r32, imm32 which
zero-extends.  The create/log tools previously evaluated the F2/F3
forms, loaded xorps (both) and movaps (create) m128 unaligned,
evaluated plain MMX pxor as xmm (log), and zero-extended mov
r16, imm16 (create).
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import evm_create_opcodes_115 as create  # noqa: E402
import evm_log_opcodes_115 as log  # noqa: E402


class _Code:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16

    def code(self, va, n):
        off = va - self.base
        return self.buf[off:off + n]


def run(module, code, xmm0=0, xmm1=0, regs=None, mem_at=None, mem=b""):
    m = module.Machine(_Code(code))
    if mem_at is not None:
        m.add_region(mem_at, 0x100)
        m.store(mem_at, len(mem), int.from_bytes(mem, "little"))
    m.xmm[0], m.xmm[1] = xmm0, xmm1
    for r, v in (regs or {}).items():
        m.regs[r] = v
    m.step(0x1000)
    return m


MODULES = (create, log)
MEM = (0x1234).to_bytes(16, "little")
BASE = 0x2000_0000


class PrefixAlignTest(unittest.TestCase):
    def test_xorps_movaps_f2_f3_refused_both(self):
        for module in MODULES:
            for code in ("f30f57c1", "f20f57c1", "66f30f57c1",
                         "f30f28c1", "f20f28c1", "66f20f28c1",
                         "f30f29c1", "f20f29c1", "66f30f29c1"):
                with self.assertRaises(module.ToolError, msg=code):
                    run(module, bytes.fromhex(code), xmm0=1, xmm1=2)

    def test_xorps_movaps_m128_alignment_both(self):
        for module in MODULES:
            m = run(module, bytes.fromhex("0f5700"), xmm0=1,
                    regs={0: BASE}, mem_at=BASE, mem=MEM)
            self.assertEqual(m.xmm[0], 0x1235)
            m = run(module, bytes.fromhex("660f2800"), xmm0=1,
                    regs={0: BASE}, mem_at=BASE, mem=MEM)
            self.assertEqual(m.xmm[0], 0x1234)
            for code in ("0f5700", "660f5700", "0f2800", "660f2800",
                         "0f2900", "660f2900"):
                with self.assertRaises(module.ToolError, msg=code):
                    run(module, bytes.fromhex(code), xmm0=1,
                        regs={0: BASE + 1}, mem_at=BASE, mem=MEM)

    def test_register_controls_both(self):
        for module in MODULES:
            m = run(module, bytes.fromhex("0f57c1"), xmm0=0x0f0f, xmm1=0xf0f0)
            self.assertEqual(m.xmm[0], 0xffff)
            m = run(module, bytes.fromhex("660f28c1"), xmm0=1, xmm1=0xabcd)
            self.assertEqual(m.xmm[0], 0xabcd)
            m = run(module, bytes.fromhex("0f29c1"), xmm0=0x1234, xmm1=1)
            self.assertEqual(m.xmm[1], 0x1234)
            # movups m128 stays unaligned-tolerant in both tools.
            m = run(module, bytes.fromhex("0f1000"), xmm0=1,
                    regs={0: BASE + 1}, mem_at=BASE, mem=MEM)
            self.assertEqual(m.xmm[0], 0x12)


class LogPxorTest(unittest.TestCase):
    def test_pxor_without_lone_66_refused(self):
        for code in ("0fefc1", "f30fefc1", "f20fefc1", "66f30fefc1"):
            with self.assertRaises(log.ToolError, msg=code):
                run(log, bytes.fromhex(code), xmm0=1, xmm1=2)
        m = run(log, bytes.fromhex("660fefc1"), xmm0=0x0f0f, xmm1=0xf0f0)
        self.assertEqual(m.xmm[0], 0xffff)


class CreateMovImm16Test(unittest.TestCase):
    def test_mov_r16_imm16_preserves_upper_bits(self):
        # 66 b8 34 12 = mov ax, 0x1234
        m = run(create, bytes.fromhex("66b83412"),
                regs={0: 0xdead_beef_cafe_0000})
        self.assertEqual(m.regs[0], 0xdead_beef_cafe_1234)

    def test_mov_r32_imm32_and_r64_imm64_controls(self):
        m = run(create, bytes.fromhex("b834120000"),
                regs={0: 0xdead_beef_cafe_0000})
        self.assertEqual(m.regs[0], 0x1234)
        m = run(create, bytes.fromhex("48b8" + "3412000000000000"),
                regs={0: 0xdead_beef_cafe_0000})
        self.assertEqual(m.regs[0], 0x1234)
        # 66 48 b8 ... is still mov rax, imm64 (REX.W wins).
        m = run(create, bytes.fromhex("6648b8" + "3412000000000000"),
                regs={0: 0xdead_beef_cafe_0000})
        self.assertEqual(m.regs[0], 0x1234)


if __name__ == "__main__":
    unittest.main()
