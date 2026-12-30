"""REX.R and REX.B select xmm8-xmm15 in the SSE forms."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import order_value_lookups_115 as mod  # noqa: E402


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


A, B, C, D = (bytes([v] * 16) for v in (0x11, 0x22, 0x81, 0x11))


class SseRexRegisters(unittest.TestCase):
    def machine(self, code):
        m = mod.Machine(FakeImage(bytes.fromhex(code)), {})
        m.xmm[0], m.xmm[1], m.xmm[8], m.xmm[9] = A, B, C, C
        m.set_reg(mod.RAX, 0)
        m.pc = BASE
        m.step()
        return m

    def test_pcmpeqb_high_registers(self):
        m = self.machine("66450f74c8")             # pcmpeqb xmm9, xmm8
        self.assertEqual(m.xmm[9], b"\xff" * 16)
        self.assertEqual(m.xmm[1], B)              # xmm1 is untouched

    def test_pand_rex_b_source(self):
        m = self.machine("66410fdbc0")             # pand xmm0, xmm8
        self.assertEqual(m.xmm[0], bytes([0x01] * 16))

    def test_pmovmskb_rex_b_source(self):
        m = self.machine("66410fd7c0")             # pmovmskb eax, xmm8
        self.assertEqual(m.get(mod.RAX, 64), 0xffff)

    def test_movd_rex_r_destination(self):
        m = self.machine("66440f6ec8")             # movd xmm9, eax
        self.assertEqual((m.xmm[9], m.xmm[1]), (bytes(16), B))

    def test_low_registers_unchanged(self):
        m = self.machine("660f74c1")               # pcmpeqb xmm0, xmm1
        self.assertEqual((m.xmm[0], m.xmm[8]), (bytes(16), C))
        self.assertEqual(self.machine("660fd7c1").get(mod.RAX, 64), 0)
        self.assertEqual(self.machine("66440fd7c0").get(mod.cpu.R8, 64), 0)   # pmovmskb r8d, xmm0


if __name__ == "__main__":
    unittest.main()
