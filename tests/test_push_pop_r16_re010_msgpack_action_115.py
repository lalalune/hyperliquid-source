import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re010_action_msgpack_number_identifier_115  # noqa: E402
import re010_action_msgpack_struct_any_115  # noqa: E402
import re010_action_type_matcher_115  # noqa: E402
import re010_action_variant_bytes_115  # noqa: E402

MODS = (re010_action_msgpack_number_identifier_115, re010_action_msgpack_struct_any_115, re010_action_type_matcher_115, re010_action_variant_bytes_115,)


def _img(mod, code):
    buf = bytes(code) + b"\x90" * 16
    img = mod.Image.__new__(mod.Image)
    img.read = lambda va, n: buf[va - 0x1000:va - 0x1000 + n]
    return img


def _make_machine(mod, sp_offset=0x100):
    m = mod.Machine.__new__(mod.Machine)
    m.r = [0] * 16
    m.xmm = [0] * 16
    m.f = {"zf": False, "cf": False, "sf": False, "of": False}
    m.inp = b""
    m.vis = b""
    m.heap = b""
    m.des = bytearray(0x40)
    m.out = bytearray(0x40)
    m.stack = bytearray(0x20000)
    base = getattr(mod, "STACK_BASE", getattr(mod, "STACK_LO", 0x500000))
    m.region = lambda a, n: (m.stack, a - base) if base <= a and a + n <= base + len(m.stack) else (None, 0)
    m.r[4] = base + sp_offset
    return m, base


class TestRe010PushPopR16(unittest.TestCase):
    def test_push_pop_r16_and_rsp_ordering(self):
        for mod in MODS:
            # 66 50 (push ax) uses 2-byte slot; 66 59 (pop cx) preserves upper 48 bits
            img = _img(mod, b"\x66\x50\x66\x59")
            m, base = _make_machine(mod, 0x200)
            m.r[0] = 0x112233445566BEEF
            m.r[1] = 0xAAAAAAAAAAAAAAAA
            ins1 = mod.decode(img, 0x1000)
            self.assertEqual(ins1.w, 16, mod.__name__)
            m.step(ins1, 0x1000 + ins1.size)
            self.assertEqual(m.r[4], base + 0x1FE, mod.__name__)
            self.assertEqual(m.stack[0x1FE:0x200], b"\xef\xbe", mod.__name__)
            ins2 = mod.decode(img, 0x1000 + ins1.size)
            m.step(ins2, 0x1000 + ins1.size + ins2.size)
            self.assertEqual(m.r[4], base + 0x200, mod.__name__)
            self.assertEqual(m.r[1], 0xAAAAAAAAAAAABEEF, mod.__name__)

            # 54 (push rsp) pushes pre-decrement rsp; 5c (pop rsp) replaces incremented rsp
            img2 = _img(mod, b"\x54\x5c")
            m2, base2 = _make_machine(mod, 0x200)
            sp0 = m2.r[4]
            i_push = mod.decode(img2, 0x1000)
            m2.step(i_push, 0x1000 + i_push.size)
            self.assertEqual(int.from_bytes(m2.stack[0x1F8:0x200], "little"), sp0, mod.__name__)
            m2.stack[0x1F8:0x200] = (base2 + 0x180).to_bytes(8, "little")
            i_pop = mod.decode(img2, 0x1000 + i_push.size)
            m2.step(i_pop, 0x1000 + i_push.size + i_pop.size)
            self.assertEqual(m2.r[4], base2 + 0x180, mod.__name__)

            # 66 5c (pop sp) at rsp[15:0]==0xfffe carries bit 16 into upper bits
            img3 = _img(mod, b"\x66\x5c")
            m3, base3 = _make_machine(mod, 0x10000 - (base % 0x10000) - 2)
            sp_in = m3.r[4]
            self.assertEqual(sp_in & 0xFFFF, 0xFFFE)
            off = sp_in - base3
            m3.stack[off:off + 2] = (0x1234).to_bytes(2, "little")
            i_pop16 = mod.decode(img3, 0x1000)
            m3.step(i_pop16, 0x1000 + i_pop16.size)
            expected = ((sp_in + 2) & ~0xFFFF) | 0x1234
            self.assertEqual(m3.r[4], expected, mod.__name__)


if __name__ == "__main__":
    unittest.main()
