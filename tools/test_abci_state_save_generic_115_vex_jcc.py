"""A VEX opcode in 0x80-0x8f (vpmaskmovd) is not a near conditional jump."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import abci_state_save_generic_115 as mod  # noqa: E402


BASE = 0x1000


class FakeImage:
    """A flat code blob at BASE, decoded by the shared decoder."""

    def __init__(self, code):
        self.size = len(code)
        self.data = bytes(code) + bytes(32)
        self.slots, self.note_target, self.panic_targets = {}, None, set()

    def fetch(self, va):
        return mod.cpu.decode(self.data, va - 0x1000, va)

    def fde_of(self, va):
        return 0x1000, 0x1000 + self.size

    def read_only(self, va):
        return None


class VexIsNotJcc(unittest.TestCase):
    def sites(self, code):
        return mod.jcc_sites(FakeImage(bytes.fromhex(code)), 0x1000)

    def test_vpmaskmov_is_not_a_branch(self):
        # vpmaskmovd ymm0, ymm1, [rax] ; vpmaskmovd [rax], ymm1, ymm0 ; ret: straight-line on the CPU
        self.assertEqual(self.sites("c4e2758c00" + "c4e2758e00" + "c3"), [])

    def test_vex_beside_a_real_branch(self):
        self.assertEqual(self.sites("c4e2758c00" + "0f8400000000" + "c3"), [(0x1000 + 5, 6)])

    def test_legacy_branches_still_listed(self):
        # je +0 ; jne near +0 ; jg near +0
        self.assertEqual(self.sites("7400" + "0f8500000000" + "0f8f00000000" + "c3"),
                         [(0x1000, 0), (0x1000 + 2, 3), (0x1000 + 8, 9)])

    def test_other_two_byte_opcodes_still_ignored(self):
        self.assertEqual(self.sites("0f94c0" + "0fb6c0" + "c3"), [])


if __name__ == "__main__":
    unittest.main()
