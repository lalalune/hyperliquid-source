import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_cap_predicate_115  # noqa: E402
import oi_price_gate_115  # noqa: E402

MODULES = (oi_cap_predicate_115, oi_price_gate_115)


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


class RepPrefixOrderTests(unittest.TestCase):
    def test_last_rep_prefix_wins_for_scalar_moves_and_arith(self):
        # F2/F3 are one prefix group and the last prefix wins:
        # F2 F3 selects the single-precision form, F3 F2 the double form.
        cases = {
            "f2f30f10c1": "movss",
            "f3f20f10c1": "movsd",
            "f2f30f58c1": "addss",
            "f3f20f58c1": "addsd",
            "f2f30f51c1": "sqrtss",
            "f3f20f51c1": "sqrtsd",
            "f2f30f5ac1": "cvtss2sd",
            "f3f20f5ac1": "cvtsd2ss",
        }
        for module in MODULES:
            for hex_bytes, op in cases.items():
                row = decode(module, hex_bytes)
                self.assertEqual(row.op, op, (module.__name__, hex_bytes))
                self.assertEqual(row.size, 5)

    def test_single_and_repeated_rep_prefixes_unchanged(self):
        cases = {
            "f30f10c1": "movss",
            "f20f10c1": "movsd",
            "f3f30f10c1": "movss",
            "f2f20f10c1": "movsd",
            "f2f3f20f10c1": "movsd",
            "f3f2f30f10c1": "movss",
        }
        for module in MODULES:
            for hex_bytes, op in cases.items():
                self.assertEqual(decode(module, hex_bytes).op, op,
                                 (module.__name__, hex_bytes))


if __name__ == "__main__":
    unittest.main()
