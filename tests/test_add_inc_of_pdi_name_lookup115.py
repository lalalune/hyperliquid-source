import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import pdi_name_lookup115 as target  # noqa: E402


class PdiAddIncOverflowTests(unittest.TestCase):
    def run_prog(self, op_insn):
        va0 = target.BODY_START
        insns = [
            target.Insn(va0, 4, "mov", ("r", target.RAX), ("i", 0x7FFF_FFFF_FFFF_FFFF), 8, "mov rax, INT64_MAX"),
            op_insn(va0 + 4),
            target.Insn(va0 + 8, 2, "jo", ("va", va0 + 18), None, 8, "jo overflow"),
            target.Insn(va0 + 10, 4, "movw", ("m", target.RDI, None, 1, 0), ("i", 0x00BB), 2, "movw [rdi], 0xbb"),
            target.Insn(va0 + 14, 1, "ret", None, None, 8, "ret"),
            target.Insn(va0 + 18, 4, "movw", ("m", target.RDI, None, 1, 0), ("i", 0x00AA), 2, "movw [rdi], 0xaa"),
            target.Insn(va0 + 22, 1, "ret", None, None, 8, "ret"),
        ]
        res = target.run_body(insns, target.Fixture([], b"", 0), {})
        return int.from_bytes(res["out"][:2], "little")

    def test_add_sets_signed_overflow_flag_for_jo(self):
        tag = self.run_prog(lambda va: target.Insn(va, 4, "add", ("r", target.RAX), ("i", 1), 8, "add rax, 1"))
        self.assertEqual(tag, 0x00AA)

    def test_inc_sets_signed_overflow_flag_for_jo(self):
        tag = self.run_prog(lambda va: target.Insn(va, 4, "inc", ("r", target.RAX), None, 8, "inc rax"))
        self.assertEqual(tag, 0x00AA)


if __name__ == "__main__":
    unittest.main()
