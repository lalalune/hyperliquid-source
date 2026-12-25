import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re011_storage_key_suffix115 as subject


class StorageKeySuffixEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if (
            not subject.TARGET.is_file()
            or subject.TARGET.stat().st_size != subject.TARGET_SIZE
        ):
            raise unittest.SkipTest("materialized node115 required")
        cls.data = subject.TARGET.read_bytes()

    def test_authenticated_target_and_frozen_vectors(self):
        metrics = subject.verify(self.data)
        self.assertEqual(metrics["body_bytes"], 411)
        self.assertEqual(metrics["selected_windows"], 3)
        self.assertEqual(metrics["key_vectors"], 258)

    def test_wrong_binary_digest_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "wrong node115 digest"):
            subject.verify_binary(self.data, "0" * 64)

    def test_changed_body_is_rejected_after_digest_is_updated(self):
        mutant = bytearray(self.data)
        mutant[subject.BODY_FILE_OFFSET + 0x100] ^= 1
        mutant = bytes(mutant)
        with self.assertRaisesRegex(ValueError, "wrong selected FDE body digest"):
            subject.verify_binary(mutant, hashlib.sha256(mutant).hexdigest())

    def test_changed_selected_window_is_rejected(self):
        mutant = bytearray(self.data)
        mutant[subject.WINDOWS[0][1]] ^= 1
        with self.assertRaisesRegex(ValueError, "wrong selected window"):
            subject.verify_windows(bytes(mutant))

    def test_malformed_vector_fields_are_rejected(self):
        text = subject.VECTORS.read_text(encoding="utf-8")
        lines = text.splitlines()
        lines[1] = lines[1].replace("\t00010203", "\t0001020", 1)
        with self.assertRaisesRegex(ValueError, "malformed address"):
            subject.verify_vectors("\n".join(lines) + "\n")

    def test_duplicate_vector_case_is_rejected(self):
        text = subject.VECTORS.read_text(encoding="utf-8")
        lines = text.splitlines()
        lines[2] = lines[2].replace(lines[2].split("\t", 1)[0], lines[1].split("\t", 1)[0], 1)
        with self.assertRaisesRegex(ValueError, "duplicate key-vector case"):
            subject.verify_vectors("\n".join(lines) + "\n")



class VectorShapeControls(unittest.TestCase):
    def test_extra_field_and_duplicate_column_are_rejected(self):
        lines = subject.VECTORS.read_text(encoding="utf-8").splitlines()
        extra = [lines[0], lines[1] + "\textra"] + lines[2:]
        with self.assertRaisesRegex(ValueError, "wrong key-vector field count"):
            subject.verify_vectors("\n".join(extra) + "\n")
        duplicate = [lines[0] + "\taddress_hex"] + [
            line + "\t" + line.split("\t")[1] for line in lines[1:]
        ]
        with self.assertRaisesRegex(ValueError, "wrong key-vector columns"):
            subject.verify_vectors("\n".join(duplicate) + "\n")
        missing = [lines[0], lines[1].rsplit("\t", 1)[0]] + lines[2:]
        with self.assertRaisesRegex(ValueError, "wrong key-vector field count"):
            subject.verify_vectors("\n".join(missing) + "\n")


class ExactTypeControls(unittest.TestCase):
    def test_exact_operands(self):
        class Va(int):
            pass
        class Keys(list):
            pass
        class Text(str):
            pass
        class Got(tuple):
            pass
        class Map(dict):
            pass
        class Blob(bytes):
            pass
        class Real(float):
            pass
        class Buf(bytearray):
            pass
        import hashlib as _hashlib
        self.assertEqual(subject._sha256(b'a'), _hashlib.sha256(b'a').hexdigest())
        self.assertEqual(subject._hex_bytes('x', 'abcd', 2), b'\xab\xcd')
        self.assertEqual(subject._hex_bytes('x', 'abcd'), b'\xab\xcd')
        for fn, args in ((subject._sha256, (Blob(b'a'),)),
                         (subject._sha256, (Buf(b'a'),)),
                         (subject._hex_bytes, (Text('x'), 'abcd', 2)),
                         (subject._hex_bytes, ('x', Text('abcd'), 2)),
                         (subject._hex_bytes, ('x', 'abcd', Va(2))),
                         (subject._hex_bytes, ('x', 'ab', True)),
                         (subject.verify_binary, (Blob(b''),)),
                         (lambda: subject.verify_binary(b'', Text('0' * 64)), ()),
                         (subject.verify_windows, (Blob(b''),)),
                         (subject.verify_vectors, (Text('x'),)),
                         (lambda: subject.verify(data=Blob(b'')), ()),
                         (lambda: subject.verify(vectors=Text('x')), ())):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)

class DeletedModuleFieldTests(unittest.TestCase):
    def test_deleted_module_fields_refused(self):
        self.assertEqual(subject._hex_bytes('x', 'abcd', 2), b'\xab\xcd')
        for field, call in (
                ('HEX_FIELD', lambda: subject._hex_bytes('x', 'abcd', 2)),
                ('WINDOWS', lambda: subject.verify_windows(b'')),
                ('TARGET_SIZE', lambda: subject.verify_binary(b'')),
                ('PREFIX_HEX', lambda: subject.verify_vectors('x')),
                ('EXPECTED_VECTOR_COUNT', lambda: subject.verify_vectors('x')),
                ('TARGET', lambda: subject.verify(vectors='x')),
                ('VECTORS', lambda: subject.verify(data=b''))):
            saved = getattr(subject, field)
            delattr(subject, field)
            try:
                with self.assertRaisesRegex(ValueError, 'missing field'):
                    call()
            finally:
                setattr(subject, field, saved)


class Surrogate2345Test(unittest.TestCase):
    def test_refuses_surrogate_text_2345(self):
        # An exact str holding a lone surrogate passed the type
        # gate, so the refusal carried text that cannot be
        # written as UTF-8 instead of refusing the text itself.
        import re011_storage_key_suffix115 as _mod2345
        for value in ('00', 'zz'):
            with self.assertRaises(ValueError):
                _mod2345._hex_bytes('\ud800', value)
        self.assertEqual(_mod2345._hex_bytes('checked field', '00'), b'\x00')


if __name__ == "__main__":
    unittest.main()
