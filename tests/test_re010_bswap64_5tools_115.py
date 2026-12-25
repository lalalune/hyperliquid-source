import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re010_action_msgpack_identifier_115 as m1  # noqa: E402
import re010_content_map_seq_visitors_115 as m2  # noqa: E402
import re010_tag_or_content_key_115 as m3  # noqa: E402
import re010_tagged_content_visitor_115 as m4  # noqa: E402
import re010_variant_payload_dispatch_115 as m5  # noqa: E402

MODS = (m1, m2, m3, m4, m5)


class _BufImg:
    def __init__(self, raw):
        self._raw = bytes(raw) + b"\x90" * 16

    def read(self, va, n):
        off = va - 0x1000
        return self._raw[off:off + n]


def _exec_one(mod, raw, r0_init, r8_init=0):
    ins = mod.decode(_BufImg(raw), 0x1000)
    m = mod.Machine.__new__(mod.Machine)
    m.r = [0] * 16
    m.r[0] = r0_init
    m.r[8] = r8_init
    m.flags = dict(z=0, c=0, s=0, o=0, p=0)
    nxt = m.step(ins, 0x1000 + ins.size)
    return ins, m, nxt


class TestRe010Bswap64Family(unittest.TestCase):
    def test_bswap64_and_bswap32_all_five(self):
        for mod in MODS:
            # 48 0f c8 = bswap rax (64-bit)
            ins64, m64, _ = _exec_one(mod, b"\x48\x0f\xc8", 0x0123456789ABCDEF)
            self.assertEqual(ins64.op, "bswap", mod.__name__)
            self.assertEqual(ins64.w, 64, mod.__name__)
            self.assertEqual(m64.r[0], 0xEFCDAB8967452301, mod.__name__)
            # 49 0f c8 = bswap r8 (64-bit REX.B)
            ins8, m8, _ = _exec_one(mod, b"\x49\x0f\xc8", 0, 0x1122334455667788)
            self.assertEqual(ins8.w, 64, mod.__name__)
            self.assertEqual(m8.r[8], 0x8877665544332211, mod.__name__)
            # 0f c8 = bswap eax (32-bit, zero-extends upper 32 bits)
            ins32, m32, _ = _exec_one(mod, b"\x0f\xc8", 0xDEADBEEF12345678)
            self.assertEqual(ins32.w, 32, mod.__name__)
            self.assertEqual(m32.r[0], 0x0000000078563412, mod.__name__)


if __name__ == "__main__":
    unittest.main()
