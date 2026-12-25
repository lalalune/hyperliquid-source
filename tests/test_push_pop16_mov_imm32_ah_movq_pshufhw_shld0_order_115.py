"""Standalone regressions for order_value_gate/order_host_checks (#115)."""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


gate = load("order_value_gate_115")

# Stub the shared evaluator so order_host_checks imports standalone.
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
host = load("order_host_checks_115")

VA = 0x1000


class FakeImage:
    def __init__(self, code):
        self.data = code

    def fetch(self, va):
        return gate.decode(self.data, va - VA, va)


def gate_machine(code, regs=None, mem=None):
    m = gate.Machine.__new__(gate.Machine)
    m.image, m.lo, m.hi = FakeImage(code), 0, 0
    m.regs = [gate.const(0)] * 16
    m.regs[gate.RSP] = gate.const(0x8000)
    for reg, value in (regs or {}).items():
        m.regs[reg] = gate.const(value)
    m.low8, m.mem, m.tags, m.regions, m.xmm = {}, dict(mem or {}), {}, [], {}
    m.flags, m.stubs, m.stop_at, m.pc = None, {}, set(), VA
    return m


class GateTests(unittest.TestCase):
    def test_push_pop_r16_moves_two_bytes(self):
        m = gate_machine(bytes([0x66, 0x50]), {gate.RAX: 0x1122334455667788})
        m.step()
        self.assertEqual(m.regs[gate.RSP].v, 0x7FFE)
        self.assertEqual([m.mem[0x7FFE], m.mem[0x7FFF]], [0x88, 0x77])
        m = gate_machine(bytes([0x66, 0x58]), {gate.RAX: 0x1122334455660000},
                         {0x8000: 0x34, 0x8001: 0x12})
        m.step()
        self.assertEqual(m.regs[gate.RSP].v, 0x8002)
        self.assertEqual(m.regs[gate.RAX].v, 0x1122334455661234)

    def test_push_rsp_stores_original_and_pop_rsp_loads(self):
        m = gate_machine(bytes([0x54]))
        m.step()
        self.assertEqual(int.from_bytes(bytes(m.mem[0x7FF8 + i] for i in range(8)), "little"), 0x8000)
        mem = {0x8000 + i: b for i, b in enumerate((0xDEADBEEFCAFEF00D).to_bytes(8, "little"))}
        m = gate_machine(bytes([0x5C]), mem=mem)
        m.step()
        self.assertEqual(m.regs[gate.RSP].v, 0xDEADBEEFCAFEF00D)

    def test_mov_r32_imm32_zero_extends_but_r64_sign_extends(self):
        m = gate_machine(bytes([0xC7, 0xC0, 0xFF, 0xFF, 0xFF, 0xFF]))
        m.step()
        self.assertEqual(m.regs[gate.RAX].v, 0xFFFFFFFF)
        m = gate_machine(bytes([0x48, 0xC7, 0xC0, 0xFF, 0xFF, 0xFF, 0xFF]))
        m.step()
        self.assertEqual(m.regs[gate.RAX].v, (1 << 64) - 1)

    def test_mov_ah_without_rex_and_spl_with_rex(self):
        m = gate_machine(bytes([0xB4, 0x7F]), {gate.RAX: 0x1122334455667788})
        m.step()
        self.assertEqual(m.regs[gate.RAX].v, 0x1122334455667F88)
        m = gate_machine(bytes([0x40, 0xB4, 0x7F]))
        m.step()
        self.assertEqual(m.regs[gate.RSP].v, 0x807F)


def host_machine():
    m = host.Machine.__new__(host.Machine)
    m.xmm, m.seen, m.pc, m.flags = {}, set(), VA, [True, False, True, False]
    return m


def insn(**kw):
    base = dict(rex=0, wide16=True, rep=0, modrm=0, off=0, size=2, va=VA)
    base.update(kw)
    return types.SimpleNamespace(**base)


class HostTests(unittest.TestCase):
    def test_movq_xmm_reads_64_bits(self):
        m = host_machine()
        m.image = types.SimpleNamespace(data=bytes([0xC1]))
        m.operand = lambda i: ("r", 1)
        m.read = lambda op, width: 0x1122334455667788 if width == 64 else self.fail(width)
        m.sse(insn(rex=0x48), 0x6E, VA)
        self.assertEqual(m.xmm[0], (0x1122334455667788).to_bytes(8, "little") + bytes(8))

    def test_mmx_form_without_66_is_not_xmm(self):
        m = host_machine()
        m.image = types.SimpleNamespace(data=bytes([0xC1]))
        m.xmm[1] = b"\xff" * 16
        m.put = lambda *a: self.fail("must not write a register")
        with self.assertRaises(host.ToolError):
            m.sse(insn(wide16=False), 0xD7, VA)

    def test_pshufhw_shuffles_high_words_only(self):
        m = host_machine()
        src = b"".join(w.to_bytes(2, "little") for w in range(8))
        m.image = types.SimpleNamespace(data=bytes([0xC0, 0b00011011]))
        m.operand = lambda i: ("r", 0)
        m.xmm[0] = src
        m.sse(insn(wide16=False, rep=0xF3), 0x70, VA)
        self.assertEqual(m.xmm[0], src[:8] + src[14:16] + src[12:14] + src[10:12] + src[8:10])

    def test_shld_masked_count_zero_rewrites_the_same_value(self):
        # Measured on x86-64: shld eax, edx, 0 keeps the flags and clears bits 63:32 of rax.
        m, out = host_machine(), []
        m.image = types.SimpleNamespace(data=bytes([0xC1, 0x00]))
        m.operand = lambda i: ("r", 1)
        m.read = lambda op, bits: 0xAABBCCDD
        m.get = lambda reg, bits: 0x11223344
        m.write = lambda *a: out.append(a)
        m.two_byte(insn(), (0x0F, 0xA4), 32, 0, VA)
        self.assertEqual(out, [(("r", 1), 32, 0xAABBCCDD)])
        self.assertEqual(m.flags, [True, False, True, False])


if __name__ == "__main__":
    unittest.main()
