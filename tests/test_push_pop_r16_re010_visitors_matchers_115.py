import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re010_content_map_seq_visitors_115  # noqa: E402
import re010_content_value_reader_115  # noqa: E402
import re010_enum_variant_matchers_115  # noqa: E402
import re010_env79_variant_matchers_115  # noqa: E402
import re010_tagged_content_visitor_115  # noqa: E402
import re010_variant_payload_dispatch_115  # noqa: E402

MODS = (re010_content_map_seq_visitors_115, re010_content_value_reader_115, re010_enum_variant_matchers_115, re010_env79_variant_matchers_115, re010_tagged_content_visitor_115, re010_variant_payload_dispatch_115,)


class _FakeImg:
    def __init__(self, code):
        self._code = bytes(code) + b"\x90" * 16

    def read(self, va, n):
        off = va - 0x1000
        return self._code[off:off + n]


def _step_seq(mod, raw, regs=None):
    img = _FakeImg(raw)
    m = mod.Machine.__new__(mod.Machine)
    m.img = img
    m.inp = b""
    m.des = b""
    m.out = bytearray(32)
    m.acc = bytearray(32)
    m.heap = []
    m.stack = bytearray(0x200)
    stack_lo = mod.STACK_TOP - len(m.stack)
    m.region = lambda a, n: (m.stack, a - stack_lo) if stack_lo <= a and a + n <= mod.STACK_TOP else (None, None)
    m.r = [0] * 16
    m.r[4] = mod.STACK_TOP - 0x40
    m.x = [bytes(16)] * 16
    m.flags = dict(z=0, c=0, s=0, o=0, p=0)
    sp0 = m.r[4]
    if regs:
        for k, v in regs.items():
            m.r[k] = v
    pc = 0x1000
    end = 0x1000 + len(raw)
    while pc < end:
        ins = mod.decode(img, pc)
        nxt = pc + ins.size
        res = m.step(ins, nxt)
        pc = nxt if res is None else res
    return m, sp0


class TestRe010PushPopR16(unittest.TestCase):
    def test_push_pop_r16_and_rsp(self):
        for mod in MODS:
            m, sp0 = _step_seq(mod, b"\x66\x50", {0: 0x1122334455661234})
            self.assertEqual(m.r[4], sp0 - 2, mod.__name__)
            self.assertEqual(int.from_bytes(m.load(sp0 - 2, 2), "little"), 0x1234, mod.__name__)
            m2, sp0 = _step_seq(mod, b"\x66\x50\x66\x59", {0: 0x112233445566BEEF, 1: 0xAAAAAAAAAAAAAAAA})
            self.assertEqual(m2.r[4], sp0, mod.__name__)
            self.assertEqual(m2.r[1], 0xAAAAAAAAAAAABEEF, mod.__name__)
            m3, sp0 = _step_seq(mod, b"\x54\x58")
            self.assertEqual(m3.r[0], sp0, mod.__name__)
            m4, sp0 = _step_seq(mod, b"\x48\x89\xe2\x48\x83\xea\x10\x52\x5c")
            self.assertEqual(m4.r[4], sp0 - 0x10, mod.__name__)


if __name__ == "__main__":
    unittest.main()
