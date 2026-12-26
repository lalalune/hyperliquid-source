import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_amount_scaler_115 as scaler  # noqa: E402
import decimal_from_f64_115 as from_f64  # noqa: E402

MODULES = (scaler, from_f64)
# (name, key, modrm) for the memory forms, base (%rax) throughout.
HINTS = [
    ("cldemote", (0x0F, 0x1C), 0x00),       # 0f 1c /0
    ("prefetchnta", (0x0F, 0x18), 0x00),    # 0f 18 /0
    ("prefetcht0", (0x0F, 0x18), 0x08),     # 0f 18 /1
    ("prefetcht1", (0x0F, 0x18), 0x10),     # 0f 18 /2
    ("prefetcht2", (0x0F, 0x18), 0x18),     # 0f 18 /3
    ("prefetchit1", (0x0F, 0x18), 0x30),    # 0f 18 /6
    ("prefetchit0", (0x0F, 0x18), 0x38),    # 0f 18 /7
]


def machine(module, modrm=0x00):
    """Machine over an image whose first byte is the given ModRM."""
    m = module.Machine.__new__(module.Machine)
    data = bytearray(64)
    data[0] = modrm
    module.cpu.Machine.__init__(m, types.SimpleNamespace(data=bytes(data)))
    m.set_reg(0, 0x2000)
    m.set_reg(3, 0x1122334455667788)
    m.flags = [True, False, True, False, True]
    m.xmm[1] = bytes(range(16))
    m.mem[0x2000] = 0x5A
    return m


def run(m, key, rep=0, wide16=False, rex=0):
    insn = types.SimpleNamespace(modrm=0, rex=rex, rep=rep, wide16=wide16,
                                 va=0x1000, size=3, off=0)
    m.two_byte(insn, key, 64 if rex & 8 else 16 if wide16 else 32, 0, 0x1000)


def state(m):
    return (m.get(0, 64), m.get(3, 64), list(m.flags), m.xmm[1], dict(m.mem))


class CldemotePrefetchTests(unittest.TestCase):
    """CLDEMOTE (0F 1C /0) and PREFETCH* (0F 18 /0-/3, /6, /7).

    Both tools model the neighbouring multi-byte NOP (0F 1F) via the
    shared evaluator, but these cache hints fell through and were
    refused as not modelled.  Encodings verified with gcc/objdump
    and natively (including on an invalid address, which does not
    fault); a hint changes no register, flag, xmm or memory state.
    """

    def test_hints_preserve_state(self):
        for module in MODULES:
            for name, key, modrm in HINTS:
                with self.subTest(module=module.__name__, hint=name):
                    m = machine(module, modrm)
                    before = state(m)
                    run(m, key)
                    self.assertEqual(state(m), before)

    def test_displaced_memory_form(self):
        # cldemote 0x8(%rbx) is 0f 1c 43 08 (objdump-verified).
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, 0x43)
                before = state(m)
                run(m, (0x0F, 0x1C))
                self.assertEqual(state(m), before)

    def test_prefixes_accepted_and_ignored(self):
        # Natively 66h/F2/F3 and REX.W forms of both hints execute.
        for module in MODULES:
            for name, key, modrm in HINTS:
                for kwargs in ({"wide16": True}, {"rep": 0xF2},
                               {"rep": 0xF3}, {"rex": 0x48}):
                    with self.subTest(module=module.__name__, hint=name,
                                      kwargs=kwargs):
                        m = machine(module, modrm)
                        before = state(m)
                        run(m, key, **kwargs)
                        self.assertEqual(state(m), before)

    def test_unknown_state_preserved(self):
        # The hinted address is not computed, so an unknown base
        # register (and unknown flags/xmm) stays unknown, unfaulted.
        for module in MODULES:
            for name, key, modrm in HINTS:
                with self.subTest(module=module.__name__, hint=name):
                    m = machine(module, modrm)
                    m.known[0] = 0
                    m.flags = [None] * 5
                    m.xmm[1] = None
                    run(m, key)
                    self.assertIsNone(m.get(0, 64))
                    self.assertEqual(m.flags, [None] * 5)
                    self.assertIsNone(m.xmm[1])

    def test_register_forms_rejected(self):
        # mod=3 is not a memory hint: 0f 1c c0 and 0f 18 c0 stay
        # unmodelled in both tools.
        for module in MODULES:
            for key in ((0x0F, 0x1C), (0x0F, 0x18)):
                with self.subTest(module=module.__name__, key=key):
                    m = machine(module, 0xC0)
                    with self.assertRaises(module.cpu.ToolError):
                        run(m, key)

    def test_reserved_reg_fields_rejected(self):
        # 0f 18 /4, /5 and 0f 1c /1 are reserved, not named hints.
        for module in MODULES:
            for key, modrm in (((0x0F, 0x18), 0x20), ((0x0F, 0x18), 0x28),
                               ((0x0F, 0x1C), 0x08)):
                with self.subTest(module=module.__name__, key=key,
                                  modrm=modrm):
                    m = machine(module, modrm)
                    with self.assertRaises(module.cpu.ToolError):
                        run(m, key)

    def test_nopl_sibling_regression(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, 0x00)  # nopl (%rax)
                before = state(m)
                run(m, (0x0F, 0x1F))
                self.assertEqual(state(m), before)


if __name__ == "__main__":
    unittest.main()
