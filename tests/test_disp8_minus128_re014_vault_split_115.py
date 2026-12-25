import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re014_funding_collect_115  # noqa: E402
import vault_split_body115  # noqa: E402


class _FakeImage:
    def __init__(self, code):
        self.code = code
        self.blob = code + b"\x90" * 32

    def exact_fde(self, va):
        return 0x1000, 0x1000 + len(self.code)

    def offset(self, va, *args, **kwargs):
        return va - 0x1000


class TestDisp8Minus128Mutants(unittest.TestCase):
    def _disps_re014(self, hex_code):
        img = _FakeImage(bytes.fromhex(hex_code))
        rows = re014_funding_collect_115.mutants_of(img, {0x1000}, 0x1000)
        return [r[2:] for r in rows if r[1] == "displacement"]

    def _disps_vault(self, hex_code):
        img = _FakeImage(bytes.fromhex(hex_code))
        orig = vault_split_body115.entry_extents
        vault_split_body115.entry_extents = lambda _: [(0x1000, 0x1000 + len(img.code))]
        try:
            rows = vault_split_body115.mutants_of(img, {0x1000})
        finally:
            vault_split_body115.entry_extents = orig
        return [r[2:] for r in rows if r[1] == "displacement"]

    def test_disp8_minus_128_encoded_as_one_byte(self):
        # mov rax, [rbx - 0x80] -> 48 8b 43 80 (1-byte disp8 = 0x80 = -128)
        self.assertEqual(self._disps_re014("488b4380"), [(0x1003, 0x80, 0x88)])
        self.assertEqual(self._disps_vault("488b4380"), [(0x1003, 0x80, 0x88)])

    def test_neighboring_displacements_preserved(self):
        # disp8 -0x40, disp8 +0x7f, disp32 +0x80, disp32 -0x81
        for fn in (self._disps_re014, self._disps_vault):
            self.assertEqual(fn("488b43c0"), [(0x1003, 0xC0, 0xC8)])
            self.assertEqual(fn("488b437f"), [(0x1003, 0x7F, 0x77)])
            self.assertEqual(fn("488b8380000000"), [(0x1003, 0x80, 0x88)])
            self.assertEqual(fn("488b837fffffff"), [(0x1003, 0x7F, 0x77)])


if __name__ == "__main__":
    unittest.main()
