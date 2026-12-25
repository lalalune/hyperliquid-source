import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_create_opcodes_115  # noqa: E402
import evm_l1_transfer_json_115  # noqa: E402
import evm_log_opcodes_115  # noqa: E402
import re015_btreeset_u32_115  # noqa: E402
import re015_rmp_write_uint_b_115  # noqa: E402
import re015_signed_action_rmp_115  # noqa: E402
import rmp_map_pairs_115  # noqa: E402
import rmp_newtype_forward_115  # noqa: E402
import rmp_pair_vec_115  # noqa: E402
import send_to_evm_data_json_115  # noqa: E402

MODS = (evm_create_opcodes_115, evm_l1_transfer_json_115, evm_log_opcodes_115, re015_btreeset_u32_115, re015_rmp_write_uint_b_115, re015_signed_action_rmp_115, rmp_map_pairs_115, rmp_newtype_forward_115, rmp_pair_vec_115, send_to_evm_data_json_115,)


class _FakeImg:
    def __init__(self, code):
        self._code = bytes(code) + b"\x90" * 32

    def code(self, va, n):
        off = va - 0x1000
        return self._code[off:off + n]


def _step_seq(mod, raw, regs=None):
    m = mod.Machine(_FakeImg(raw))
    sp0 = m.regs[4]
    if regs:
        for k, v in regs.items():
            m.regs[k] = v
    pc = 0x1000
    end = 0x1000 + len(raw)
    while pc < end:
        pc = m.step(pc)
    return m, sp0


class TestStepVaMovsxdPushPop(unittest.TestCase):
    def test_movsxd_without_rexw(self):
        for mod in MODS:
            m, _ = _step_seq(mod, b"\x63\xc1", {0: 0x1122334455667788, 1: 0xDEADBEEF80000001})
            self.assertEqual(m.regs[0], 0x0000000080000001, mod.__name__)
            m2, _ = _step_seq(mod, b"\x66\x63\xc1", {0: 0x1122334455667788, 1: 0xDEADBEEF00008001})
            self.assertEqual(m2.regs[0], 0x1122334455668001, mod.__name__)
            m3, _ = _step_seq(mod, b"\x48\x63\xc1", {0: 0, 1: 0x80000001})
            self.assertEqual(m3.regs[0], 0xFFFFFFFF80000001, mod.__name__)

    def test_push_pop_r16(self):
        for mod in MODS:
            m, sp0 = _step_seq(mod, b"\x66\x50", {0: 0x1122334455661234})
            self.assertEqual(m.regs[4], sp0 - 2, mod.__name__)
            self.assertEqual(m.load(sp0 - 2, 2), 0x1234, mod.__name__)
            m2, sp0 = _step_seq(mod, b"\x66\x50\x66\x59", {0: 0x112233445566BEEF, 1: 0xAAAAAAAAAAAAAAAA})
            self.assertEqual(m2.regs[4], sp0, mod.__name__)
            self.assertEqual(m2.regs[1], 0xAAAAAAAAAAAABEEF, mod.__name__)


if __name__ == "__main__":
    unittest.main()
