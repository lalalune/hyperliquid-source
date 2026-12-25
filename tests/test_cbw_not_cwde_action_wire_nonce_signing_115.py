import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_wire_nonce_admission_115  # noqa: E402
import action_wire_signing_digest_115  # noqa: E402

TOOLS = (action_wire_nonce_admission_115, action_wire_signing_digest_115)


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def run_bytes(tool, raw, rax):
    machine = tool.Machine(None)
    machine.regs[tool.RAX] = rax
    machine.step(tool.decode(window(raw), 0))
    return machine.regs[tool.RAX]


class CbwTests(unittest.TestCase):
    def test_decode_66_98_is_cbw_not_cwde(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                self.assertEqual(tool.decode(window([0x66, 0x98]), 0).op, "cbw")
                self.assertEqual(tool.decode(window([0x98]), 0).op, "cwde")
                self.assertEqual(
                    tool.decode(window([0x48, 0x98]), 0).op, "cdqe")

    def test_cbw_sign_extends_al_into_ax_only(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # AL=0x80 -> AX=0xFF80; bits above AX are preserved.
                self.assertEqual(
                    run_bytes(tool, [0x66, 0x98], 0xDEADBEEF12340080),
                    0xDEADBEEF1234FF80)
                # AL=0x7F -> AX=0x007F, clearing AH.
                self.assertEqual(
                    run_bytes(tool, [0x66, 0x98], 0xDEADBEEF1234FF7F),
                    0xDEADBEEF1234007F)

    def test_cwde_cdqe_controls(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                self.assertEqual(
                    run_bytes(tool, [0x98], 0xDEADBEEF12348000),
                    0xFFFF8000)
                self.assertEqual(
                    run_bytes(tool, [0x48, 0x98], 0xDEADBEEF80000000),
                    0xFFFFFFFF80000000)


if __name__ == "__main__":
    unittest.main()
