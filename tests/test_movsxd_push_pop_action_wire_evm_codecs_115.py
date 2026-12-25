import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_wire_gov_vote_codec_115  # noqa: E402
import action_wire_vote_weight_writer_115  # noqa: E402
import evm_call_outcome_codec_115  # noqa: E402
import evm_tx_type_name_codec_115  # noqa: E402

MODS = (action_wire_gov_vote_codec_115, action_wire_vote_weight_writer_115, evm_call_outcome_codec_115, evm_tx_type_name_codec_115,)


class _DummyImg:
    def __init__(self, code):
        self._code = bytes(code) + b"\x90" * 16
        self.cache = {}

    def read(self, va, n):
        off = va - 0x1000
        return self._code[off:off + n]


def _run_code(mod, raw, regs=None):
    code = bytes(raw) + b"\xc3"
    m = mod.Machine(_DummyImg(code), {})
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


if __name__ == "__main__":
    unittest.main()
