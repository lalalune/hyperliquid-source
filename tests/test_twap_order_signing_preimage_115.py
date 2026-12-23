"""Exact vector-row encoding checks for the TWAP signing preimage tool.

The three stored vectors spell quantity/m/nonce/expiry as u64,
asset as u32, b/r/t as JSON booleans and the vault as 40 hex
chars. Coerced spellings (bool quantity, float/string flags,
spaced vault hex) must refuse instead of signing a different
action than the vector states.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import twap_order_signing_preimage_115 as subject


def row(**overrides):
    base = {"name": "hand", "quantity": 123456789, "asset": 7,
            "b": True, "r": False, "m": 42, "t": True,
            "nonce": 42, "expiry": 123456, "vaultAddress": None}
    base.update(overrides)
    return base


class TwapSigningPreimageRowTests(unittest.TestCase):
    def test_genuine_row_encodes(self):
        action, suffix = subject.encode_input(row())
        self.assertEqual(len(action), 0x200)
        self.assertEqual(len(suffix), 0x30)
        self.assertEqual(
            subject.expected_suffix(row()),
            (42).to_bytes(8, "big") + b"\x00"
            + b"\x00" + (123456).to_bytes(8, "big"))

    def test_coerced_spellings_refuse(self):
        for overrides in ({"quantity": True}, {"quantity": -1},
                          {"quantity": 1 << 64}, {"m": 1.0},
                          {"asset": 1 << 32}, {"asset": "7"},
                          {"b": 1}, {"r": 0}, {"t": "true"},
                          {"nonce": False}, {"expiry": False},
                          {"expiry": -1},
                          {"vaultAddress": "00 " * 13 + "0"},
                          {"vaultAddress": "0x" + "00" * 19},
                          {"vaultAddress": 7}):
            with self.assertRaises(subject.VerificationError, msg=repr(overrides)):
                subject.encode_input(row(**overrides))

    def test_suffix_spellings_refuse(self):
        for overrides in ({"nonce": True}, {"expiry": 1.5},
                          {"vaultAddress": "zz" * 20}):
            with self.assertRaises(subject.VerificationError, msg=repr(overrides)):
                subject.expected_suffix(row(**overrides))

    def test_respelled_field_keys_refuse(self):
        class Resp(str):
            pass
        def respell(record, name):
            record[Resp(name)] = record.pop(name)
            return record
        for name in ("quantity", "m", "asset", "b", "r", "t",
                     "expiry", "nonce", "vaultAddress"):
            with self.assertRaises(KeyError, msg=name):
                subject.encode_input(respell(row(), name))
        for name in ("nonce", "expiry", "vaultAddress"):
            with self.assertRaises(KeyError, msg=name):
                subject.expected_suffix(respell(row(), name))

    def test_vault_and_absent_expiry_encode(self):
        vault = "000102030405060708090a0b0c0d0e0f10111213"
        self.assertEqual(
            subject.expected_suffix(row(vaultAddress=vault, expiry=None)),
            (42).to_bytes(8, "big") + b"\x01" + bytes.fromhex(vault))

    def test_selector_must_be_exact_qword(self):
        self.assertEqual(subject._exact_selector(row(selector=5)), 5)
        self.assertEqual(
            subject._exact_selector(row(selector=(1 << 64) - 1)),
            (1 << 64) - 1)
        for selector in (True, 1.0, "1", -1, 1 << 64, None):
            with self.assertRaises(subject.VerificationError,
                                   msg=repr(selector)):
                subject._exact_selector(row(selector=selector))


class RequireExactTests(unittest.TestCase):
    def test_require_exact_bool_and_str(self):
        import twap_order_signing_preimage_115 as mod
        for condition in (1, 0, "false", "", None, [1]):
            with self.assertRaisesRegex(mod.VerificationError, "exact bool"):
                mod.require(condition, "checked fact")
        for message in (123, None, b"x"):
            with self.assertRaisesRegex(mod.VerificationError, "exact str"):
                mod.require(True, message)
        mod.require(True, "checked fact")
        with self.assertRaisesRegex(mod.VerificationError, "checked fact"):
            mod.require(False, "checked fact")



class Surrogate1415Test(unittest.TestCase):
    def test_refuses_malformed_input_1415(self):
        # Malformed input passed unchecked, so the outcome carried
        # text that cannot be written as UTF-8 (or died raw)
        # instead of refusing the input itself.
        with self.assertRaisesRegex(subject.VerificationError, "main"):
            subject.main(['\ud800'])
        with self.assertRaisesRegex(subject.VerificationError, "main"):
            subject.main(['--out', '\ud800'])
        with self.assertRaisesRegex(subject.VerificationError, "main"):
            subject.main(['--out', ''])
        with self.assertRaisesRegex(subject.VerificationError, "main"):
            subject.main('--out')
        with self.assertRaises(SystemExit) as _help:
            subject.main(['--help'])
        self.assertEqual(_help.exception.code, 0)
if __name__ == "__main__":
    unittest.main()
