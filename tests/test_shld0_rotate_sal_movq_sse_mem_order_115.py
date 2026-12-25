"""Standalone regressions for order_gate_checks/order_value_lookups (#115)."""
import importlib.util
import pathlib
import struct
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

# Stub the shared evaluator so both tools import standalone.
cpu = types.ModuleType("decimal_scaled_u64")
cpu.U64 = (1 << 64) - 1
cpu.RAX, cpu.RCX, cpu.RDX, cpu.RSI, cpu.RDI, cpu.R8, cpu.R9 = 0, 1, 2, 6, 7, 8, 9
cpu.CALLER_SAVED = (0, 1, 2, 6, 7, 8, 9, 10, 11)
cpu.STACK, cpu.RETURN_MARK = 0x8000, 0x6000


class _Base:
    pass


class _Done(Exception):
    pass


cpu.Machine, cpu.Done = _Base, _Done
sys.modules["decimal_scaled_u64"] = cpu


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


gate = load("order_gate_checks_115")
lookups = load("order_value_lookups_115")
VA = 0x1000


def machine(mod):
    m = mod.Machine.__new__(mod.Machine)
    m.xmm, m.seen, m.pc = {}, set(), VA
    m.flags = [False, True, False, None, False]
    return m


def insn(**kw):
    base = dict(rex=0, wide16=True, rep=0, modrm=0, off=0, size=2, va=VA)
    base.update(kw)
    return types.SimpleNamespace(**base)


class ShldZeroTests(unittest.TestCase):
    def test_masked_count_zero_rewrites_the_same_value_both_files(self):
        for mod in (gate, lookups):
            for count in (0, 32):  # 32 masks to 0 at 32 bits
                m = machine(mod)
                m.flags = [True, False, True, False, False]
                m.image = types.SimpleNamespace(data=bytes([0xC1, count]))
                m.operand = lambda i: ("r", 1)
                m.read = lambda op, bits: 0xAABBCCDD
                m.get = lambda reg, bits: 0x11223344
                out = []
                m.write = lambda *a: out.append(a)
                m.two_byte(insn(), (0x0F, 0xA4), 32, 0, VA)
                self.assertEqual(out, [(("r", 1), 32, 0xAABBCCDD)])
                self.assertEqual(m.flags[:4], [True, False, True, False])


class RotateSalTests(unittest.TestCase):
    def test_rol_ror_count_one(self):
        m = machine(gate)
        self.assertEqual(m.shift(0, 0x80000001, 1, 32), 0x00000003)
        self.assertEqual(m.flags[:4], [True, True, False, True])  # ZF/SF preserved
        m = machine(gate)
        self.assertEqual(m.shift(1, 0x00000003, 1, 32), 0x80000001)
        self.assertEqual(m.flags[:4], [True, True, False, True])

    def test_rcl_rcr_through_carry(self):
        m = machine(gate)  # CF in = False
        self.assertEqual(m.shift(2, 0x80000000, 1, 32), 0)
        self.assertEqual(m.flags[:4], [True, True, False, True])
        m = machine(gate)
        m.flags[0] = True
        self.assertEqual(m.shift(3, 0x00000001, 1, 32), 0x80000000)
        self.assertEqual(m.flags[:4], [True, True, False, True])

    def test_rcl_unknown_carry_is_unknown(self):
        m = machine(gate)
        m.flags[0] = None
        self.assertIsNone(m.shift(2, 0x12345678, 1, 32))

    def test_rol_byte_full_turns_set_carry_from_lsb(self):
        m = machine(gate)
        self.assertEqual(m.shift(0, 0xA5, 16, 8), 0xA5)
        self.assertEqual(m.flags[:4], [True, True, False, None])

    def test_sal_is_shl_alias_with_masked_count(self):
        m = machine(gate)
        self.assertEqual(m.shift(6, 0x40000000, 33, 32), 0x80000000)
        self.assertEqual(m.flags[:4], [False, False, True, True])


class SseTests(unittest.TestCase):
    def test_movq_xmm_reads_64_bits_movd_reads_32(self):
        m = machine(lookups)
        m.image = types.SimpleNamespace(data=bytes([0xC1]))
        m.operand = lambda i: ("r", 1)
        m.read = lambda op, width: 0x1122334455667788 if width == 64 else self.fail(width)
        m.sse(insn(rex=0x48), 0x6E)
        self.assertEqual(m.xmm[0], (0x1122334455667788).to_bytes(8, "little") + bytes(8))
        m.read = lambda op, width: 0xAABBCCDD if width == 32 else self.fail(width)
        m.sse(insn(rex=0), 0x6E)
        self.assertEqual(m.xmm[0], (0xAABBCCDD).to_bytes(4, "little") + bytes(12))

    def test_pand_pcmpeqb_memory_source_is_loaded(self):
        pattern = bytes(range(16))
        for op, want in ((0xDB, pattern), (0x74, bytes(0xFF if b == 0xFF else 0 for b in pattern))):
            m = machine(lookups)
            m.image = types.SimpleNamespace(data=bytes([0x00]))  # mod=0, reg=0, rm=0
            m.xmm[0] = b"\xff" * 16
            m.operand = lambda i: ("m", 0x2000)
            m.address = lambda operand: 0x2000
            low, high = struct.unpack("<QQ", pattern)
            m.load = lambda at, size: low if at == 0x2000 else high
            m.sse(insn(), op)
            self.assertEqual(m.xmm[0], want)

    def test_pmovmskb_memory_source_refused_and_rexw_puts_64(self):
        m = machine(lookups)
        m.image = types.SimpleNamespace(data=bytes([0x00]))
        m.xmm[0] = b"\x80" * 16
        m.put = lambda *a: self.fail("must not write a register")
        with self.assertRaises(lookups.ToolError):
            m.sse(insn(), 0xD7)
        m.image = types.SimpleNamespace(data=bytes([0xC1]))  # mod=3, reg=0, rm=1
        m.xmm[1] = bytes([0x80] + [0] * 15)
        seen = []
        m.put = lambda reg, width, value: seen.append((reg, width, value))
        m.sse(insn(rex=0x48), 0xD7)
        self.assertEqual(seen, [(0, 64, 1)])


if __name__ == "__main__":
    unittest.main()
