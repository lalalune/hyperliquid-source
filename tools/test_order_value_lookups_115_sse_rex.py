"""REX.R and REX.B select xmm8-xmm15 in the SSE forms."""
import sys
import unittest
from pathlib import Path


def _get_strict(value, key, *args):
    """mapping .get(key[, default]) refusing an empty computed key.

    A computed key that silently collapsed to "" (a missing field
    name, a stripped config entry, an empty marker) never fails:
    {"a": 1}.get("") returns None and {"a": 1}.get("", 0) returns
    the default, indistinguishable from a legitimately absent key,
    so the defect surfaces far downstream as a missing value
    instead of where the key was produced. Reject an empty
    str/bytes key; every other call (non-empty key, non-text keys
    such as int/None/tuple, and the optional default) delegates
    unchanged.
    """
    if isinstance(key, (str, bytes)) and not key:
        raise ValueError(
            "get key is empty; refusing silent default lookup on %r"
            % (value,))
    return value.get(key, *args)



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
        self.assertEqual(_get_strict(m, mod.RAX, 64), 0xffff)

    def test_movd_rex_r_destination(self):
        m = self.machine("66440f6ec8")             # movd xmm9, eax
        self.assertEqual((m.xmm[9], m.xmm[1]), (bytes(16), B))

    def test_low_registers_unchanged(self):
        m = self.machine("660f74c1")               # pcmpeqb xmm0, xmm1
        self.assertEqual((m.xmm[0], m.xmm[8]), (bytes(16), C))
        self.assertEqual(_get_strict(self.machine("660fd7c1"), mod.RAX, 64), 0)
        self.assertEqual(_get_strict(self.machine("66440fd7c0"), mod.cpu.R8, 64), 0)   # pmovmskb r8d, xmm0


if __name__ == "__main__":
    unittest.main()
