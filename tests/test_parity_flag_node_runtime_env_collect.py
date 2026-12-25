import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node_runtime_env_collect as target  # noqa: E402


class ParityFlagTests(unittest.TestCase):
    """PF (even parity of the low result byte) + JP/JNP per Intel SDM.

    Regression: flags_arith()/shift set CF/ZF/SF/OF but no PF and
    condition() had no p/np arm (CONDS lists them), so a real
    jp/jnp in the #115 replay raised EmuError unsupported condition.
    Sibling #115 emulators already model PF exactly this way.
    """

    CASES = [
        # (op, a, b, pf) -- result low byte decides PF
        ("add", 1, 2, True),        # 3: two bits set
        ("add", 1, 1, False),       # 2: one bit set
        ("add", 0xFF00, 0, True),   # low byte 0x00
        ("add", 0x100, 1, False),   # low byte 0x01 (parity is low-byte only)
        ("sub", 5, 2, True),        # 3
        ("sub", 5, 3, False),       # 2
        ("cmp", 5, 2, True),
        ("cmp", 5, 3, False),
        ("xor", 3, 0, True),
        ("xor", 1, 0, False),
        ("and", 0xFF, 0x0F, True),  # 0x0F: four bits set
        ("or", 0x80, 0, False),
    ]

    def make_cpu(self):
        import types
        return types.SimpleNamespace(cf=False, zf=False, sf=False, of=False, pf=None)

    def check(self, op, a, b, pf):
        cpu = self.make_cpu()
        target.flags_arith(cpu, op, a, b, 64)
        self.assertIs(cpu.pf, pf)
        self.assertIs(target.condition(cpu, 10), pf)       # jp
        self.assertIs(target.condition(cpu, 11), not pf)   # jnp

    def test_pf_from_defining_ops(self):
        for op, a, b, pf in self.CASES:
            with self.subTest(op=op, a=hex(a), b=hex(b)):
                self.check(op, a, b, pf)

    def test_cpu_init(self):
        cpu = target.Cpu(None)
        self.assertIs(getattr(cpu, "pf", None), False)


if __name__ == "__main__":
    unittest.main()
