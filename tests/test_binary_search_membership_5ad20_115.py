import os
import unittest
"""Model tests for node #115 routine 0x5d5ad20 (binary-search membership)."""
from tools.binary_search_membership_5ad20_115 import (
    lower_bound, present)


def _rec(data):
    return (data, len(data))


def test_empty_range_is_absent():
    assert present([], _rec(b"abc")) is False
    assert lower_bound([], _rec(b"abc")) == 0


def test_exact_record_is_present():
    records = [_rec(b"a"), _rec(b"ab"), _rec(b"b"), _rec(b"c")]
    assert present(records, _rec(b"ab")) is True
    assert present(records, _rec(b"c")) is True


def test_between_records_is_absent():
    records = [_rec(b"a"), _rec(b"c")]
    assert present(records, _rec(b"b")) is False
    assert lower_bound(records, _rec(b"b")) == 1


def test_outside_range_is_absent():
    records = [_rec(b"b"), _rec(b"c")]
    assert present(records, _rec(b"a")) is False
    assert present(records, _rec(b"d")) is False


def test_prefix_shorter_key_is_absent():
    records = [_rec(b"abc")]
    assert present(records, _rec(b"ab")) is False
    assert present(records, _rec(b"abcd")) is False


def test_duplicate_equal_records_are_present():
    records = [_rec(b"a"), _rec(b"b"), _rec(b"b"), _rec(b"c")]
    assert present(records, _rec(b"b")) is True
    assert lower_bound(records, _rec(b"b")) == 1  # first equal record


def test_length_field_truncates_buffer():
    records = [(b"abcXYZ", 3)]
    assert present(records, _rec(b"abc")) is True
    assert present(records, _rec(b"abcX")) is False


def test_length_outside_buffer_is_rejected():
    # Slicing alone would truncate (b"ab", 100) to b"ab" and report a
    # false exact match for the 2-byte key; a negative length would
    # likewise drop bytes from the end instead of failing.
    for record in [(b"ab", 100), (b"abc", -1), (b"ab", True)]:
        try:
            present([record], _rec(b"ab"))
        except ValueError:
            continue
        raise AssertionError(f"accepted out-of-buffer length: {record!r}")


def test_length_read_at_qword_width():
    # The +0x08 length is a qword: 2**64 + 2 reads as 2.
    records = [(b"abXYZ", (1 << 64) + 2)]
    assert present(records, _rec(b"ab")) is True
    assert present(records, (b"abXYZ", (1 << 64) + 3)) is False


def test_empty_key_and_empty_record():
    records = [_rec(b""), _rec(b"a")]
    assert present(records, _rec(b"")) is True
    assert present(records, _rec(b"a")) is True
    assert present([_rec(b"a")], _rec(b"")) is False


def test_halving_path_over_larger_range():
    records = [_rec(bytes([c])) for c in range(ord("a"), ord("z") + 1)]
    for c in range(ord("a"), ord("z") + 1):
        assert present(records, _rec(bytes([c]))) is True
    assert present(records, _rec(b"aa")) is False
    assert lower_bound(records, _rec(b"aa")) == 1


def test_empty_range_leaves_the_key_unread():
    # 0x5d5ad4f skips the first key load and 0x5d5ade2 skips the tail.
    assert lower_bound([], None) == 0
    assert present([], (b"x", True)) is False


def test_negative_or_noninteger_length_is_rejected():
    for bad in (-1, True, 1.0):
        for records, key in ([(b"abc", bad)], _rec(b"ab")), ([_rec(b"ab")], (b"abc", bad)):
            try:
                present(records, key)
            except ValueError:
                pass
            else:
                raise AssertionError(f"length {bad!r} was accepted")


def test_malformed_buffer_is_rejected_not_aliased():
    # bytes(2) is b"\x00\x00": an int buffer must not alias a
    # two-NUL record and report a false exact match, and a
    # str/None/list buffer must refuse with ValueError, not
    # TypeError. A malformed record shape refuses the same way.
    for record in [(2, 2), ("ab", 2), (None, 0), ([97, 98], 2),
                   b"ab", None, (b"ab",)]:
        try:
            present([record], _rec(b"\x00\x00"))
        except ValueError:
            continue
        raise AssertionError(f"accepted malformed record: {record!r}")


def test_bytes_like_buffers_and_exact_length():
    class WideInt(int):
        pass

    for buffer in (bytearray(b"ab"), memoryview(b"ab")):
        assert present([(buffer, 2)], _rec(b"ab")) is True
    try:
        present([(b"ab", WideInt(2))], _rec(b"ab"))
    except ValueError:
        pass
    else:
        raise AssertionError("int-subclass length was accepted")



class BinarySearchMembership5ad20115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'tools', 'binary_search_membership_5ad20_115.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _B(bytes):
            pass
        class _L(list):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.present(_L([(b'a', 1)]), (b'a', 1))
        with self.assertRaises(ValueError):
            tool.present([(_B(b'a'), 1)], (b'a', 1))
        with self.assertRaises(ValueError):
            tool._byte_sign(_B(b'a'), b'b')
        self.assertTrue(tool.present([(b'a', 1), (b'b', 1)], (b'b', 1)))
        self.assertEqual(tool.lower_bound([], None), 0)

