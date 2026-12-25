import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re006_tif_codec_115  # noqa: E402
import re007_borrow_lend_codec_115  # noqa: E402
import re007_margin_identifier_115  # noqa: E402
import re007_margin_mode_codec_115  # noqa: E402
import risk_outcome_kind_codec_115  # noqa: E402
import re009_indexed_artifact_content_115  # noqa: E402

MODS = (re006_tif_codec_115, re007_borrow_lend_codec_115, re007_margin_identifier_115, re007_margin_mode_codec_115, risk_outcome_kind_codec_115, re009_indexed_artifact_content_115,)


def _make_img(mod, raw):
    buf = bytes(raw) + b"\xc3" + b"\x90" * 16
    img = mod.Image.__new__(mod.Image)
    img.cache = {}
    img.read = lambda va, n: buf[va - 0x1000:va - 0x1000 + n]
    return img


def _run_code(mod, raw, regs=None):
    m = mod.Machine(_make_img(mod, raw), {})
    if regs:
        for k, v in regs.items():
            m.regs[k] = v
    m.run(0x1000, limit=32)
    return m, mod.STACK_TOP - 8


class TestCodecEmulatorFixes(unittest.TestCase):
    def test_movsxd_without_rexw(self):
        for mod in MODS:
            m, _ = _run_code(mod, b"\x63\xc1", {0: 0x1122334455667788, 1: 0xDEADBEEF80000001})
            self.assertEqual(m.regs[0], 0x0000000080000001, mod.__name__)
            m2, _ = _run_code(mod, b"\x66\x63\xc1", {0: 0x1122334455667788, 1: 0xDEADBEEF00008001})
            self.assertEqual(m2.regs[0], 0x1122334455668001, mod.__name__)
            m3, _ = _run_code(mod, b"\x48\x63\xc1", {0: 0, 1: 0x80000001})
            self.assertEqual(m3.regs[0], 0xFFFFFFFF80000001, mod.__name__)

    def test_push_pop_r16_and_rsp(self):
        for mod in MODS:
            m, _ = _run_code(mod, b"\x66\x50\x66\x59", {0: 0x112233445566BEEF, 1: 0xAAAAAAAAAAAAAAAA})
            self.assertEqual(m.regs[1], 0xAAAAAAAAAAAABEEF, mod.__name__)
            m2, sp0 = _run_code(mod, b"\x66\x50\x48\x89\xe2\x48\x83\xc4\x02", {0: 0x1234})
            self.assertEqual(sp0 - m2.regs[2], 2, mod.__name__)
            self.assertEqual(m2.load(m2.regs[2], 2), 0x1234, mod.__name__)
            m3, sp0 = _run_code(mod, b"\x54\x58")
            self.assertEqual(m3.regs[0], sp0, mod.__name__)
            m4, sp0 = _run_code(mod, b"\x48\x89\xe3\x48\x89\xe2\x48\x83\xea\x10\x52\x5c\x48\x89\xe0\x48\x89\xdc")
            self.assertEqual(m4.regs[0], sp0 - 0x10, mod.__name__)


    def test_pop_sp_carry_boundary(self):
        # mov rbx, rsp; mov rsp, rdi; 66 pop sp; mov rax, rsp; mov rsp, rbx; ret
        code = b"\x48\x89\xe3\x48\x89\xfc\x66\x5c\x48\x89\xe0\x48\x89\xdc"
        for mod in MODS:
            base = (mod.STACK_TOP & ~0xffff) - 0x10000
            sp_in = base - 2  # low 16 bits == 0xfffe; +2 carries into bit 16
            m = mod.Machine(_make_img(mod, code), {})
            m.regs[7] = sp_in  # rdi
            m.store(sp_in, 0x1234, 2)
            m.run(0x1000, limit=32)
            self.assertEqual(m.regs[0], base | 0x1234, mod.__name__)


if __name__ == "__main__":
    unittest.main()
