import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_amount_scaler_115 as scaler  # noqa: E402
import decimal_from_f64_115 as from_f64  # noqa: E402

MODULES = (scaler, from_f64)
FENCES = {"lfence": 0xE8, "mfence": 0xF0, "sfence": 0xF8}  # 0f ae /5, /6, /7


def machine(module, modrm=0xE8):
    """Machine over an image whose first byte is the given ModRM."""
    m = module.Machine.__new__(module.Machine)
    data = bytearray(64)
    data[0] = modrm
    module.cpu.Machine.__init__(m, types.SimpleNamespace(data=bytes(data)))
    m.set_reg(0, 0x1122334455667788)
    m.set_reg(3, 0x2000)
    m.flags = [True, False, True, False, True]
    m.xmm[1] = bytes(range(16))
    m.mem[0x2000] = 0x5A
    return m


def run(m, rep=0, wide16=False, rex=0, key=(0x0F, 0xAE)):
    insn = types.SimpleNamespace(modrm=0, rex=rex, rep=rep, wide16=wide16,
                                 va=0x1000, size=3, off=0)
    m.two_byte(insn, key, 64 if rex & 8 else 16 if wide16 else 32, 0, 0x1000)


def state(m):
    return (m.get(0, 64), m.get(3, 64), list(m.flags), m.xmm[1], dict(m.mem))


class FenceTests(unittest.TestCase):
    """LFENCE/MFENCE/SFENCE (0F AE /5-/7) in both decimal evaluators.

    Both tools model the neighbouring multi-byte NOP (0F 1F) via the
    shared evaluator, but the fences fell through and were refused as
    not modelled.  Encodings verified with gcc/objdump (0f ae e8/f0/f8)
    and natively; a fence only orders memory accesses, so executing
    one changes no register, flag, xmm or memory state here.
    """

    def test_fences_preserve_state(self):
        for module in MODULES:
            for name, modrm in FENCES.items():
                with self.subTest(module=module.__name__, fence=name):
                    m = machine(module, modrm)
                    before = state(m)
                    run(m)
                    self.assertEqual(state(m), before)

    def test_rm_field_ignored(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, 0xE9)  # lfence with rm=1, objdump: lfence
                before = state(m)
                run(m)
                self.assertEqual(state(m), before)

    def test_rex_prefix_accepted(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, 0xF8)  # rex.W sfence, objdump/native ok
                before = state(m)
                run(m, rex=0x48)
                self.assertEqual(state(m), before)

    def test_unknown_state_preserved(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.flags = [None] * 5
                m.xmm[1] = None
                run(m)
                self.assertEqual(m.flags, [None] * 5)
                self.assertIsNone(m.xmm[1])

    def test_prefixed_fences_rejected(self):
        # 66 0f ae e8 is #UD (objdump: (bad), native SIGILL) and
        # f3 0f ae e8 is incsspd, not a fence.
        for module in MODULES:
            for kwargs in ({"wide16": True}, {"rep": 0xF3}, {"rep": 0xF2}):
                with self.subTest(module=module.__name__, kwargs=kwargs):
                    m = machine(module)
                    with self.assertRaises(module.cpu.ToolError):
                        run(m, **kwargs)

    def test_memory_forms_rejected(self):
        # 0f ae 28 is xrstor (%rax) and 0f ae 38 is clflush (%rax):
        # memory forms stay unmodelled, only mod=3 fences execute.
        for module in MODULES:
            for modrm in (0x28, 0x38):
                with self.subTest(module=module.__name__, modrm=modrm):
                    m = machine(module, modrm)
                    with self.assertRaises(module.cpu.ToolError):
                        run(m)

    def test_other_register_forms_rejected(self):
        # mod=3 with reg 4 (0f ae e0) is not a fence.
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, 0xE0)
                with self.assertRaises(module.cpu.ToolError):
                    run(m)

    def test_nopl_sibling_regression(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, 0x00)  # nopl (%rax)
                before = state(m)
                run(m, key=(0x0F, 0x1F))
                self.assertEqual(state(m), before)


if __name__ == "__main__":
    unittest.main()
