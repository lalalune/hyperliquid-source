import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import open_order_threshold_115 as m_oo  # noqa: E402
import re015_abstraction_kind_codec_115 as m_abs  # noqa: E402


class _ReadImg:
    def __init__(self, raw):
        self._raw = bytes(raw) + b"\x90" * 16

    def read(self, va, n):
        off = va - 0x1000
        return self._raw[off:off + n]


class TestX86EmulatorsWave1(unittest.TestCase):
    def test_re015_abstraction_kind_movsxd_no_rexw(self):
        for raw, r0, r1, expected in (
            (b"\x63\xc1\xc3", 0x1122334455667788, 0xDEADBEEF80000001, 0x0000000080000001),
            (b"\x66\x63\xc1\xc3", 0x1122334455667788, 0xDEADBEEF00008001, 0x1122334455668001),
            (b"\x48\x63\xc1\xc3", 0, 0x80000001, 0xFFFFFFFF80000001),
        ):
            m = m_abs.Machine(_ReadImg(raw), {})
            m.regs[0] = r0
            m.regs[1] = r1
            m.run(0x1000)
            self.assertEqual(m.regs[0], expected)

    def test_open_order_threshold_push_pop_r16_and_rsp(self):
        def run_code(raw, regs=None):
            code = bytes(raw) + b"\xc3"
            insns = []
            i = 0
            while i < len(code):
                ins = m_oo.decode_one(code, i, 0x1000 + i)
                insns.append(ins)
                i += ins.size
            m = m_oo.Machine(None, insns)
            base = m.arena(0x200)
            sp = base.base + 0x100
            m.regs[4] = sp
            m.store(sp, 8, 0)
            if regs:
                for k, v in regs.items():
                    m.regs[k] = v
            m.run(0x1000, limit=32)
            return m, sp

        m, _ = run_code(b"\x66\x50\x66\x59", {0: 0x112233445566BEEF, 1: 0xAAAAAAAAAAAAAAAA})
        self.assertEqual(m.regs[1], 0xAAAAAAAAAAAABEEF)
        m2, sp0 = run_code(b"\x54\x58")
        self.assertEqual(m2.regs[0], sp0)


if __name__ == "__main__":
    unittest.main()
