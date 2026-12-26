#!/usr/bin/env python3
"""DIVSD with a zero divisor in the ledger #115 emulators.

Both tools decoded F2 0F 5E (divsd) but answered every NaN case
with math.nan, the positive QNaN: 0/0 lost the indefinite QNaN's
sign and a NaN dividend lost its sign and payload (a signalling
NaN was not quieted either).
"""
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
UPPER = 0x1122334455667788


def _load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / 'tools' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = (_load('ledger_maps_115'), _load('ledger_push_115'))


def divsd(m, dividend, divisor):
    ins = m.decode_one(bytes.fromhex('f20f5ec1') + b'\x90' * 16, 0, 0x1000)
    assert ins.op == 'divsd'
    mach = m.Machine(None, [ins])
    mach.xmm[0] = [dividend, UPPER]
    mach.xmm[1] = [divisor, 0]
    mach.do_sse(ins)
    return mach.xmm[0]


class DivsdZeroDivisorTest(unittest.TestCase):
    def test_zero_over_zero_is_indefinite_qnan(self):
        for m in MODULES:
            with self.subTest(m.__name__):
                self.assertEqual(divsd(m, 0, 0),
                                 [0xFFF8000000000000, UPPER])
                self.assertEqual(divsd(m, 0x8000000000000000, 0),
                                 [0xFFF8000000000000, UPPER])
                self.assertEqual(divsd(m, 0, 0x8000000000000000),
                                 [0xFFF8000000000000, UPPER])

    def test_nan_dividend_quieted_sign_payload_kept(self):
        for m in MODULES:
            with self.subTest(m.__name__):
                # Signalling NaN: quiet bit set, payload kept.
                self.assertEqual(divsd(m, 0x7FF4000000000001, 0),
                                 [0x7FFC000000000001, UPPER])
                # Negative quiet NaN: unchanged, not math.nan.
                self.assertEqual(divsd(m, 0xFFF8000000001234, 0),
                                 [0xFFF8000000001234, UPPER])

    def test_signed_infinity_and_normal_division_unchanged(self):
        for m in MODULES:
            with self.subTest(m.__name__):
                one = 0x3FF0000000000000
                self.assertEqual(divsd(m, one, 0)[0], 0x7FF0000000000000)
                self.assertEqual(divsd(m, one, 0x8000000000000000)[0],
                                 0xFFF0000000000000)
                self.assertEqual(divsd(m, 0x7FF0000000000000, 0)[0],
                                 0x7FF0000000000000)
                # inf/inf and ordinary division already agreed.
                self.assertEqual(
                    divsd(m, 0x7FF0000000000000, 0x7FF0000000000000)[0],
                    0xFFF8000000000000)
                self.assertEqual(divsd(m, 0x4018000000000000,
                                       0x4008000000000000),
                                 [0x4000000000000000, UPPER])


if __name__ == '__main__':
    unittest.main()
