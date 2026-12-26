import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_amount_scale as mod  # noqa: E402


def machine(mnemonic):
    # One instruction at 0x1000, fallthrough to RET_MAGIC.
    return mod.Machine([(0x1000, mnemonic, (("r", mod.RAX, 1),), mod.RET_MAGIC)], None, {})


class SignedConditionTests(unittest.TestCase):
    # (sf, of, zf) -> setl, setge, setle, setg per Intel SDM:
    # L: SF != OF; GE: SF == OF; LE: ZF or SF != OF; G: not ZF and SF == OF.
    CASES = [
        ((False, False, False), (0, 1, 0, 1)),
        ((True, False, False), (1, 0, 1, 0)),
        ((False, True, False), (1, 0, 1, 0)),
        ((True, True, False), (0, 1, 0, 1)),
        ((False, False, True), (0, 1, 1, 0)),
        ((True, False, True), (1, 0, 1, 0)),
    ]

    def test_signed_setcc(self):
        for (sf, of, zf), expected in self.CASES:
            for mnemonic, want in zip(("setl", "setge", "setle", "setg"), expected):
                with self.subTest(mnemonic=mnemonic, sf=sf, of=of, zf=zf):
                    m = machine(mnemonic)
                    m.setreg(mod.RAX, 0x11223344556677AA)
                    m.sf, m.of, m.zf = sf, of, zf
                    m.run(0x1000)
                    # Byte write: only AL changes, upper bytes preserved.
                    self.assertEqual(m.regs[mod.RAX], 0x1122334455667700 | want)

    def test_signed_jcc_and_cmovcc_dispatch(self):
        # The CC table also generates j*/cmov* handlers; a taken jl
        # (SF != OF) must redirect pc instead of raising Unmodelled.
        m = mod.Machine([(0x1000, "jl", (("t", 0x2000),), mod.RET_MAGIC)], None, {})
        m.sf, m.of, m.zf = True, False, False
        m.pc = 0x1000
        m.code[0x1000][0](m.code[0x1000][1])
        self.assertEqual(m.pc, 0x2000)


if __name__ == "__main__":
    unittest.main()
