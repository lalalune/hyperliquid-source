"""Exact-bytes identity checks in Ip-variant / lazy-cache models (#115).

Both models document their byte inputs as exact bytes/bytearray
(the Ip writer even names the int/list spellings bytes() would
fabricate), but guarded them with tuple membership
(``type(x) in (bytes, bytearray)``). Membership compares by
equality, so an int/list subclass whose metaclass answers True
to ``__eq__`` passed as exact and bytes() spelled the chunk /
key / record from it: five NULs for an int 5, b"AB" for a list
[65, 66], a 32-NUL record blob for an int 32. The Ip writer's
ctx list/tuple guard had the same hole for a dict subclass.
Identity checks refuse all of these; exact inputs are unchanged.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from tools.ip_variant_json_2ff40_115 import Buffer, write_ip_variant
from tools.lazy_cache_adapter_548a0_115 import build_record


class _LyingMeta(type):
    def __eq__(cls, other):
        return True


class _EvilInt(int, metaclass=_LyingMeta):
    """An int that membership-checks as bytes: bytes(5) is 5 NULs."""


class _EvilList(list, metaclass=_LyingMeta):
    """A list that membership-checks as bytes: bytes([65]) is b'A'."""


class _EvilCtx(dict, metaclass=_LyingMeta):
    """A dict that membership-checks as list/tuple, spelling ctx[0]."""

    def __init__(self, buf):
        super().__init__(buf=buf)
        self._buf = buf

    def __getitem__(self, key):
        return self._buf


def _payload(value, ctx):
    ctx[0].append_bytes(b"1")
    return 0


class ExactBytesIdentityTest(unittest.TestCase):
    def test_ip_buffer_initial_int_spelling_refused(self):
        with self.assertRaises(ValueError):
            Buffer(capacity=8, initial=_EvilInt(5))

    def test_ip_append_list_spelling_refused(self):
        buf = Buffer(capacity=8)
        with self.assertRaises(ValueError):
            buf.append_bytes(_EvilList([65, 66]))
        self.assertEqual(buf.bytes(), b"")

    def test_ip_ctx_dict_spelling_refused(self):
        buf = Buffer(capacity=16)
        with self.assertRaises(ValueError):
            write_ip_variant(None, _EvilCtx(buf), _payload)
        self.assertEqual(buf.bytes(), b"")

    def test_lazy_record_int_spelling_refused(self):
        y = [7]
        with self.assertRaises(ValueError):
            build_record(0, _EvilInt(32), y, [])
        self.assertEqual(y, [7])

    def test_lazy_record_list_spelling_refused(self):
        y = [7]
        with self.assertRaises(ValueError):
            build_record(0, _EvilList([65] * 32), y, [])
        self.assertEqual(y, [7])

    def test_exact_inputs_unchanged(self):
        buf = Buffer(capacity=16, initial=b"AB")
        buf.append_bytes(bytearray(b"C"))
        self.assertEqual(buf.bytes(), b"ABC")
        out = Buffer(capacity=16)
        self.assertEqual(write_ip_variant(None, [out], _payload), 0)
        self.assertEqual(out.bytes(), b'{"Ip":1}')
        out2 = Buffer(capacity=16)
        self.assertEqual(write_ip_variant(None, (out2,), _payload), 0)
        self.assertEqual(out2.bytes(), b'{"Ip":1}')
        y = [7]
        record = build_record(3, bytes(range(32)), y, [])
        self.assertEqual(record.blob, bytes(range(32)))
        self.assertEqual(record.moved, 7)
        self.assertEqual(y, [0])


if __name__ == "__main__":
    unittest.main()
