import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import dex_registry_entry_stages_115 as entry  # noqa: E402
import evm_arith_opcodes_115 as evm  # noqa: E402


class EntryImage:
    def __init__(self, code):
        self.code = bytes(code) + bytes(16)
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        return self.code[va:va + n]


def run_mul(code, rax, rdx, rcx):
    m = entry.Machine(EntryImage(code), set(), {}, {}, set())
    m.regs[0], m.regs[2], m.regs[1] = rax, rdx, rcx
    m.run(0)
    return m.regs[0], m.regs[2], m.cf, m.of


class EvmImage:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16

    def code(self, va, n):
        off = va - self.base
        return self.buf[off:off + n]


def run_evm(code, rax=0, rbx=0):
    cls = evm.XMachine
    m = cls.__new__(cls)
    m.image = EvmImage(code)
    m.cache = {}
    m.override = {}
    m.seen = set()
    m.regs = [0] * 16
    m.xmm = [0] * 16
    m.regions = []
    m.stubs = {}
    m.words = {}
    m.steps = 0
    m.writes = 0
    m.stops = set()
    m.calls = []
    m.regs[0] = rax
    m.regs[3] = rbx
    m.cf = m.of = m.zf = m.sf = m.pf = False
    m.step(m.image.base)
    return m


class MulOperandSizeEntryStages(unittest.TestCase):
    def test_mul_r32(self):
        # f7 e1 c3 = mul ecx; ret. Garbage above bit 31 must not
        # participate; EDX:EAX = 1:0xfffffffe, upper halves zeroed.
        self.assertEqual(
            run_mul([0xf7, 0xe1, 0xc3], 0xdeadbeef_ffffffff,
                    0x11111111_22222222, 0x33333333_00000002),
            (0xfffffffe, 1, True, True))
        self.assertEqual(
            run_mul([0xf7, 0xe1, 0xc3], 0xdeadbeef_00000003,
                    0x11111111_22222222, 0x33333333_00000004),
            (12, 0, False, False))

    def test_mul_r16(self):
        # 66 f7 e1 c3 = mul cx; ret. DX:AX = 1:0xfffe, upper 48 preserved.
        self.assertEqual(
            run_mul([0x66, 0xf7, 0xe1, 0xc3], 0xaaaa_bbbb_cccc_ffff,
                    0x1111_2222_3333_4444, 0x5555_6666_7777_0002),
            (0xaaaa_bbbb_cccc_fffe, 0x1111_2222_3333_0001, True, True))

    def test_mul_r64_unchanged(self):
        self.assertEqual(
            run_mul([0x48, 0xf7, 0xe1, 0xc3], 1 << 63, 0x1111, 2),
            (0, 1, True, True))


class LzcntZfEvmArith(unittest.TestCase):
    def test_lzcnt_zf_is_result_zero_not_source_zero(self):
        # f3 48 0f bd c3 = lzcnt rax, rbx. ZF = (result == 0),
        # CF = (source == 0).
        m = run_evm(b"\xf3\x48\x0f\xbd\xc3", rbx=1 << 63)
        self.assertEqual((m.regs[0], m.cf, m.zf), (0, False, True))
        m = run_evm(b"\xf3\x48\x0f\xbd\xc3", rbx=0)
        self.assertEqual((m.regs[0], m.cf, m.zf), (64, True, False))
        m = run_evm(b"\xf3\x48\x0f\xbd\xc3", rbx=1)
        self.assertEqual((m.regs[0], m.cf, m.zf), (63, False, False))

    def test_bsr_zf_control(self):
        # 48 0f bd c3 = bsr rax, rbx. ZF = (source == 0).
        m = run_evm(b"\x48\x0f\xbd\xc3", rbx=0x10)
        self.assertEqual((m.regs[0], m.zf), (4, False))
        m = run_evm(b"\x48\x0f\xbd\xc3", rax=0x1234, rbx=0)
        self.assertTrue(m.zf)


if __name__ == "__main__":
    unittest.main()
