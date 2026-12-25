import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.modules.setdefault("elf_index", types.SimpleNamespace(sections=lambda *a: []))
sys.modules.setdefault("fde_extents", types.SimpleNamespace(eh_frame_records=lambda *a: []))

import re007_margin_mode_codec_115 as target  # noqa: E402


class FakeImage(target.Image):
    def __init__(self, code):
        self.data = bytes(code) + b"\x90" * 16
        self.secs = [{"name": ".text", "type": 1, "flags": 6,
                      "address": 0x1000, "offset": 0, "size": len(self.data)}]
        self.cache = {}


class IncDecOfTests(unittest.TestCase):
    """INC/DEC set OF on signed overflow and preserve CF (Intel SDM).

    Regression: the handler set only ZF/SF, leaving OF stale, so a
    following jle/jg (both decoded here) read the previous OF.
    """

    def run_code(self, code, rax, stale_of, cf=False):
        m = target.Machine(FakeImage(code), {})
        m.regs[0] = rax
        m.of = stale_of
        m.cf = cf
        m.run(0x1000)
        return m

    def test_inc_dec_of_and_cf_preserved(self):
        # inc rax; ret / dec rax; ret
        cases = [
            (b"\x48\xff\xc0\xc3", (1 << 63) - 1, True),   # INT64_MAX + 1
            (b"\x48\xff\xc0\xc3", 41, False),
            (b"\x48\xff\xc8\xc3", 1 << 63, True),          # INT64_MIN - 1
            (b"\x48\xff\xc8\xc3", 41, False),
            (b"\xff\xc0\xc3", (1 << 31) - 1, True),         # 32-bit inc
            (b"\xff\xc8\xc3", 1 << 31, True),               # 32-bit dec
        ]
        for code, rax, of in cases:
            for stale in (True, False):
                with self.subTest(code=code.hex(), rax=hex(rax), stale=stale):
                    m = self.run_code(code, rax, stale, cf=True)
                    self.assertIs(m.of, of)
                    self.assertTrue(m.cf)  # INC/DEC preserve CF

    def test_jle_after_inc_uses_inc_of(self):
        # inc rax; jle +6; mov eax,1; ret; mov eax,2; ret
        # INT64_MAX+1 = INT64_MIN: SF=1, OF=1, ZF=0 -> jle not taken.
        code = b"\x48\xff\xc0\x7e\x06\xb8\x01\x00\x00\x00\xc3\xb8\x02\x00\x00\x00\xc3"
        m = self.run_code(code, (1 << 63) - 1, False)
        self.assertEqual(m.regs[0], 1)


if __name__ == "__main__":
    unittest.main()
