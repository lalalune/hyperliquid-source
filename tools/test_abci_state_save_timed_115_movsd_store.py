"""movsd xmm, xmm in its store encoding (f2 0f 11) keeps the upper half of the destination."""
import struct
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import abci_state_save_timed_115 as mod  # noqa: E402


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


RAX = mod.cpu.RAX


class MovsdRegisterStore(unittest.TestCase):
    def machine(self, code):
        with mock.patch.object(mod, "roles_for", return_value={}):
            m = mod.Machine(FakeImage(bytes.fromhex(code)), None, BASE)
        m.xmm[0], m.xmm[1] = struct.pack("<QQ", 1, 2), struct.pack("<QQ", 3, 4)
        m.xmm[9] = struct.pack("<QQ", 5, 6)
        m.set_reg(RAX, 0x9000)
        m.pc = BASE
        m.step()
        return m

    def test_register_store_keeps_upper_half(self):
        m = self.machine("f20f11c1")                 # movsd xmm1, xmm0; the CPU gives {1, 4}
        self.assertEqual(struct.unpack("<QQ", m.xmm[1]), (1, 4))

    def test_register_store_rex_b(self):
        m = self.machine("f2410f11c1")               # movsd xmm9, xmm0
        self.assertEqual(struct.unpack("<QQ", m.xmm[9]), (1, 6))

    def test_register_load_keeps_upper_half(self):
        m = self.machine("f20f10c8")                 # movsd xmm1, xmm0
        self.assertEqual(struct.unpack("<QQ", m.xmm[1]), (1, 4))

    def test_memory_store_writes_eight_bytes(self):
        m = self.machine("f20f1100")                 # movsd [rax], xmm0
        self.assertEqual((m.load(0x9000, 8), m.load(0x9008, 1)), (1, None))


if __name__ == "__main__":
    unittest.main()
