"""The disp8 of call [r13+disp8] (41 ff 55 ib) is sign-extended."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import abci_block_root115 as mod  # noqa: E402


class FakeImage:
    def __init__(self, raw):
        self.raw = bytes.fromhex(raw).ljust(8, b"\x90")

    BASE = 0x1000

    def _check(self, va, size):
        # The previous double ignored `va` and always returned the
        # blob prefix (or the va itself), so a decoder reading at
        # the wrong address still saw the intended bytes.
        offset = va - self.BASE
        if offset < 0 or size < 0 or offset + size > len(self.raw):
            raise AssertionError(
                f"read outside image: va={va:#x} size={size} "
                f"image=[{self.BASE:#x}, {self.BASE + len(self.raw):#x})")
        return offset

    def read(self, va, size, executable=False):
        offset = self._check(va, size)
        return self.raw[offset:offset + size]

    def offset(self, va, size, executable=False):
        self._check(va, size)
        return va

    def containing_fde(self, va):
        return None


class VcallDisplacement(unittest.TestCase):
    def row(self, raw, kind="vcall"):
        return mod.decode_transfer(FakeImage(raw), 0x1000, kind)

    def test_negative_displacement_is_not_a_positive_slot(self):
        # The CPU calls through [r13-8] / [r13-128]; neither is vtable slot 0xf8 / 0x80.
        for raw in ("41ff55f8", "41ff5580"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                self.row(raw)

    def test_positive_displacements_unchanged(self):
        for raw, slot in (("41ff5500", "0x0"), ("41ff5518", "0x18"), ("41ff557f", "0x7f")):
            row = self.row(raw)
            self.assertEqual((row["target"], row["target_type"], row["bytes_hex"]), (slot, "vtable_offset", raw))

    def test_relative_transfers_unchanged(self):
        self.assertEqual(self.row("e8fbffffff", "call")["target"], "0x1000")
        self.assertEqual(self.row("ebfe", "jump")["target"], "0x1000")
        self.assertEqual(self.row("0f8400000000", "branch")["target"], "0x1006")


if __name__ == "__main__":
    unittest.main()
