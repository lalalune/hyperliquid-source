"""Exact-shape guards for the twap signing-writer verifier."""
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import twap_order_signing_writer_115 as subject


class RequireExactTests(unittest.TestCase):
    def test_require_exact_bool_and_str(self):
        for condition in (1, 0, 'false', '', None, [1]):
            with self.subTest(condition=condition):
                with self.assertRaisesRegex(
                        subject.EvidenceError, 'exact bool'):
                    subject.require(condition, 'checked fact')
        for message in (123, None, b'x'):
            with self.subTest(message=message):
                with self.assertRaisesRegex(
                        subject.EvidenceError, 'exact str'):
                    subject.require(True, message)
        subject.require(True, 'checked fact')
        with self.assertRaisesRegex(subject.EvidenceError, 'checked fact'):
            subject.require(False, 'checked fact')

    def test_verify_exact_bytes_and_check_identity(self):
        # A falsy non-bool must not skip the digest identity
        # check, and a truthy spelling must not enable it.
        for check_identity in (1, 0, 'false', '', None, [1]):
            with self.subTest(check_identity=check_identity):
                with self.assertRaisesRegex(
                        subject.EvidenceError,
                        'check_identity must be exact bool'):
                    subject.verify(b'', check_identity=check_identity)
        for data in (bytearray(), memoryview(b''), '', None, [0]):
            with self.subTest(data=type(data).__name__):
                with self.assertRaisesRegex(
                        subject.EvidenceError,
                        'data must be exact bytes'):
                    subject.verify(data)
        # Exact shapes still reach the size check unchanged.
        with self.assertRaisesRegex(subject.EvidenceError, 'target size'):
            subject.verify(b'', check_identity=False)



class Surrogate1515Test(unittest.TestCase):
    def test_refuses_malformed_input_1515(self):
        # Malformed input passed unchecked, so the outcome carried
        # text that cannot be written as UTF-8 (or died raw)
        # instead of refusing the input itself.
        with self.assertRaisesRegex(subject.EvidenceError, "exact str"):
            subject.require(True, '\ud800')
        with self.assertRaisesRegex(subject.EvidenceError, "exact str"):
            subject.require(False, '\ud800')
        with self.assertRaisesRegex(subject.EvidenceError, "exact str"):
            subject.require(False, '')
        subject.require(True, 'checked fact')
        with self.assertRaisesRegex(subject.EvidenceError, "main"):
            subject.main(['\ud800'])
        with self.assertRaisesRegex(subject.EvidenceError, "main"):
            subject.main(['--target', '\ud800'])
        with self.assertRaisesRegex(subject.EvidenceError, "main"):
            subject.main(['--target', ''])
        with self.assertRaisesRegex(subject.EvidenceError, "main"):
            subject.main('--target')
        with self.assertRaises(SystemExit) as _help:
            subject.main(['--help'])
        self.assertEqual(_help.exception.code, 0)
if __name__ == "__main__":
    unittest.main()
