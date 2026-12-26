import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_scaled_u64 as cpu  # noqa: E402
import order_host_checks_115  # noqa: E402
import order_value_lookups_115  # noqa: E402

MODS = (order_host_checks_115, order_value_lookups_115)
DST = struct.pack("<8h", 1, -1, 0, 32767, -32768, 5, 5, -5)
SRC = struct.pack("<8h", 0, 0, 0, 32767, -32768, 6, 4, -6)
WANT = struct.pack("<8H", 0xFFFF, 0, 0, 0, 0, 0, 0xFFFF, 0xFFFF)


class _DummyImage:
    def __init__(self, code):
        self.data = bytes(code) + b"\x90" * 8
        self._cache = {}

    def fetch(self, va):
        if va not in self._cache:
            self._cache[va] = cpu.decode(self.data, va - 0x1000, va)
        return self._cache[va]

    def read_only(self, at):
        return None


def _machine(mod, code):
    m = mod.Machine(_DummyImage(code), {})
    m.pc = 0x1000
    m.flags = [True, False, True, False, True]
    return m


class TestPcmpgtw(unittest.TestCase):
    def test_register_signed_word_lanes(self):
        for mod in MODS:
            m = _machine(mod, b"\x66\x0f\x65\xca")  # pcmpgtw xmm1, xmm2
            m.xmm[1], m.xmm[2] = DST, SRC
            m.step()
            self.assertEqual(m.xmm[1], WANT, mod.__name__)
            self.assertEqual(m.pc, 0x1004, mod.__name__)
            self.assertEqual(m.flags, [True, False, True, False, True], mod.__name__)

    def test_self_compare_is_zero_even_when_unknown(self):
        for mod in MODS:
            m = _machine(mod, b"\x66\x0f\x65\xc9")  # pcmpgtw xmm1, xmm1
            m.step()
            self.assertEqual(m.xmm[1], bytes(16), mod.__name__)

    def test_memory_source_and_rex(self):
        for mod in MODS:
            # pcmpgtw xmm9, [rax+1] (unaligned m128, as sibling forms allow)
            m = _machine(mod, b"\x66\x44\x0f\x65\x48\x01")
            m.set_reg(cpu.RAX, 0x2000)
            for i, byte in enumerate(SRC):
                m.mem[0x2001 + i] = byte
            m.xmm[9] = DST
            m.step()
            self.assertEqual(m.xmm[9], WANT, mod.__name__)

    def test_mmx_and_rep_forms_refused(self):
        for mod in MODS:
            for code in (b"\x0f\x65\xca", b"\x66\xf2\x0f\x65\xca", b"\x66\xf3\x0f\x65\xca"):
                m = _machine(mod, code)
                m.xmm[1], m.xmm[2] = DST, SRC
                with self.assertRaises(Exception, msg=(mod.__name__, code.hex())):
                    m.step()


if __name__ == "__main__":
    unittest.main()
