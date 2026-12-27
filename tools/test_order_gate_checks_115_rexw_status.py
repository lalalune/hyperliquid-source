"""REX.W overrides 0x66: 66 48 b9 loads an imm64, which is not a 16-bit status word."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import order_gate_checks_115 as mod  # noqa: E402


BASE = 0x1000


class FakeImage:
    """A flat code blob at BASE, decoded by the shared decoder."""

    def __init__(self, code):
        self.size = len(code)
        self.data = bytes(code) + bytes(32)
        self.slots, self.note_target, self.panic_targets = {}, None, set()

    def fetch(self, va):
        # Guard the offset: va < BASE would make va - BASE negative
        # and decode bytes from the end of the blob instead of
        # failing, silently feeding the decoder wrong bytes.
        if not BASE <= va < BASE + len(self.data):
            raise AssertionError(
                f"fetch outside image: va={va:#x} "
                f"image=[{BASE:#x}, {BASE + len(self.data):#x})")
        return mod.cpu.decode(self.data, va - BASE, va)

    def fde_of(self, va):
        return BASE, BASE + self.size

    def read_only(self, va):
        return None


class RexWStatusConstants(unittest.TestCase):
    def scan(self, code):
        return mod.movw_status_constants(FakeImage(bytes.fromhex(code)), "resolve")

    def setUp(self):
        saved = mod.START["resolve"]
        self.addCleanup(mod.START.__setitem__, "resolve", saved)
        mod.START["resolve"] = BASE

    def test_rexw_imm64_is_not_a_status_word(self):
        # CPU: 66 48 b9 01..08 sets rcx = 0x0807060504030201
        self.assertEqual(self.scan("6648b90102030405060708" + "c3"), [])

    def test_rexw_form_does_not_hide_a_real_word(self):
        self.assertEqual(self.scan("6648ba0102030405060708" + "66b9a201" + "c3"), [(BASE + 11, 0x1a2)])

    def test_16_bit_forms_still_reported(self):
        # mov cx, 0x1a2 ; mov dx, 0x6a ; mov word [rdi], 0x62
        self.assertEqual(self.scan("66b9a201" + "66ba6a00" + "66c7076200" + "c3"),
                         [(BASE, 0x1a2), (BASE + 4, 0x6a), (BASE + 8, 0x62)])

    def test_32_bit_form_still_ignored(self):
        self.assertEqual(self.scan("b9a2010000" + "c3"), [])


if __name__ == "__main__":
    unittest.main()
