import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_insert_ring_115  # noqa: E402
import book_peer_links_115  # noqa: E402
import const_name_flow_115  # noqa: E402
import oi_fold_scale_115  # noqa: E402
import twap_finish_115  # noqa: E402
import vault_withdraw_gate_115  # noqa: E402

MOD_MAP = {'book_insert_ring_115': book_insert_ring_115, 'book_peer_links_115': book_peer_links_115, 'const_name_flow_115': const_name_flow_115, 'oi_fold_scale_115': oi_fold_scale_115, 'twap_finish_115': twap_finish_115, 'vault_withdraw_gate_115': vault_withdraw_gate_115}


def _reader(raw):
    buf = bytes(raw) + b"\x90" * 16
    return lambda va, n: buf[va - 0x1000:va - 0x1000 + n]


class TestX86EmulatorFixes(unittest.TestCase):
    def test_66_f2_0f_scalar_arith_precedence(self):
        for name, (op_byte, want_op) in {'book_insert_ring_115': (92, 'subsd'), 'book_peer_links_115': (92, 'subsd'), 'const_name_flow_115': (92, 'subsd'), 'oi_fold_scale_115': (92, 'subsd'), 'twap_finish_115': (92, 'subsd'), 'vault_withdraw_gate_115': (88, 'addsd')}.items():
            mod = MOD_MAP[name]
            row = mod.decode(_reader(bytes([0x66, 0xF2, 0x0F, op_byte, 0xC1])), 0x1000)
            self.assertEqual(row.op, want_op, name)
            self.assertEqual(row.width, 8, name)

    def test_66_f2_0f_70_pshuflw_precedence(self):
        for name in ('vault_withdraw_gate_115',):
            mod = MOD_MAP[name]
            row = mod.decode(_reader(b"\x66\xf2\x0f\x70\xc1\x1b"), 0x1000)
            self.assertEqual(row.op, "pshuflw", name)
            self.assertEqual(row.target, 0x1B, name)
            self.assertEqual(row.width, 16, name)

if __name__ == "__main__":
    unittest.main()
