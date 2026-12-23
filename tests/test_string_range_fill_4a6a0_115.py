"""Tests for the node #115 string range-fill model 0x5d4a6a0 (RE-001)."""
import unittest

from tools.string_range_fill_4a6a0_115 import (
    StringObject,
    fresh_string,
    string_range_fill,
)


class TestStringRangeFill(unittest.TestCase):
    def test_empty_range(self):
        dest = fresh_string()
        string_range_fill(dest, b"")
        self.assertEqual(dest.data, b"")
        self.assertEqual(dest.size, 0)
        self.assertEqual(dest.terminator, 0)
        self.assertTrue(dest.inline)
        self.assertEqual(dest.capacity, 15)

    def test_single_byte_fast_path(self):
        dest = fresh_string()
        string_range_fill(dest, b"Z")
        self.assertEqual(dest.data, b"Z")
        self.assertEqual(dest.size, 1)
        self.assertEqual(dest.terminator, 0)
        self.assertTrue(dest.inline)

    def test_short_range(self):
        dest = fresh_string()
        string_range_fill(dest, b"hello")
        self.assertEqual(dest.data, b"hello")
        self.assertEqual(dest.size, 5)
        self.assertEqual(dest.terminator, 0)
        self.assertTrue(dest.inline)
        self.assertEqual(dest.capacity, 15)

    def test_sso_boundary_15_stays_inline(self):
        dest = fresh_string()
        payload = b"0123456789abcde"
        string_range_fill(dest, payload)
        self.assertEqual(dest.data, payload)
        self.assertTrue(dest.inline)
        self.assertEqual(dest.capacity, 15)
        self.assertEqual(dest.terminator, 0)

    def test_heap_boundary_16_allocates(self):
        dest = fresh_string()
        payload = b"0123456789abcdef"
        string_range_fill(dest, payload)
        self.assertEqual(dest.data, payload)
        self.assertFalse(dest.inline)
        self.assertGreaterEqual(dest.capacity, 16)
        self.assertEqual(dest.terminator, 0)
        self.assertFalse(dest.abandoned_heap_buffer)

    def test_long_range(self):
        dest = fresh_string()
        payload = bytes(range(256)) * 2
        string_range_fill(dest, payload)
        self.assertEqual(dest.data, payload)
        self.assertFalse(dest.inline)
        self.assertGreaterEqual(dest.capacity, len(payload))
        self.assertEqual(dest.terminator, 0)

    def test_embedded_nul_bytes_copied_by_length(self):
        dest = fresh_string()
        payload = b"a\x00b\x00c"
        string_range_fill(dest, payload)
        self.assertEqual(dest.data, payload)
        self.assertEqual(dest.size, 5)
        self.assertEqual(dest.terminator, 0)

    def test_short_copy_into_reused_heap_buffer_keeps_pointer(self):
        dest = StringObject(buffer=bytearray(64), size=3,
                            capacity=63, inline=False)
        string_range_fill(dest, b"xy")
        self.assertEqual(dest.data, b"xy")
        self.assertFalse(dest.inline)
        self.assertEqual(dest.capacity, 63)
        self.assertEqual(dest.terminator, 0)

    def test_long_copy_replaces_heap_buffer_without_free(self):
        dest = StringObject(buffer=bytearray(64), size=3,
                            capacity=63, inline=False)
        string_range_fill(dest, b"0123456789abcdefghij")
        self.assertEqual(dest.data, b"0123456789abcdefghij")
        self.assertTrue(dest.abandoned_heap_buffer)
        self.assertGreaterEqual(dest.capacity, 20)

    def test_source_not_modified(self):
        source = bytearray(b"unchanged")
        dest = fresh_string()
        string_range_fill(dest, bytes(source))
        self.assertEqual(bytes(source), b"unchanged")

    def test_short_overflow_is_a_model_guard(self):
        dest = StringObject(buffer=bytearray(4), size=0,
                            capacity=3, inline=True)
        with self.assertRaises(ValueError):
            string_range_fill(dest, b"1234567890")




class TestNativeWidth(unittest.TestCase):
    def test_size_read_at_qword_width(self):
        dest = StringObject(buffer=bytearray(b"hello\x00pad"),
                            size=(1 << 64) + 3, capacity=15)
        self.assertEqual(dest.data, b"hel")
        self.assertEqual(dest.terminator, ord("l"))
        dest.size = -1
        self.assertEqual(dest.data, b"hello\x00pad")
        self.assertIsNone(dest.terminator)

    def test_bool_size_refused_capacity_unread_on_short_path(self):
        dest = StringObject(buffer=bytearray(b"hello\x00pad"),
                            size=True, capacity=True)
        with self.assertRaises(ValueError):
            dest.data
        # The short path never reads +0x10 capacity.
        string_range_fill(dest, b"hi")
        self.assertEqual(dest.size, 2)
        self.assertIs(dest.capacity, True)


class TestBufferAndSourceShapes(unittest.TestCase):
    def test_memoryview_source_copied_by_length(self):
        dest = fresh_string()
        string_range_fill(dest, memoryview(b"hello"))
        self.assertEqual(dest.data, b"hello")
        self.assertEqual(dest.terminator, 0)

    def test_int_buffer_refused_instead_of_nul_alias(self):
        # bytearray(5) is five NUL bytes; an int is not a buffer.
        for bad in (5, "abc", [104, 105]):
            with self.assertRaises(TypeError):
                StringObject(buffer=bad)

    def test_immutable_dest_buffer_refused_before_mutation(self):
        dest = fresh_string()
        dest.buffer = b"0123456789abcdef"
        with self.assertRaises(ValueError):
            string_range_fill(dest, b"hi")
        self.assertEqual(dest.size, 0)

    def test_int_subclass_size_refused(self):
        class Wide(int):
            pass

        dest = StringObject(buffer=bytearray(b"hello\x00pad"),
                            size=Wide(3), capacity=15)
        with self.assertRaises(ValueError):
            dest.data


    def test_dest_and_source_shapes_exact(self):
        class Duck:
            def __init__(self):
                self.buffer = bytearray(16)
                self.size = 0
                self.capacity = 15
                self.inline = True
                self.abandoned_heap_buffer = False

        class Sub(StringObject):
            pass

        class Source(bytes):
            pass

        for bad_dest in (Duck(), Sub()):
            with self.assertRaises(ValueError):
                string_range_fill(bad_dest, b"hi")
        dest = fresh_string()
        with self.assertRaises(TypeError):
            string_range_fill(dest, Source(b"hi"))
        self.assertEqual(dest.size, 0)
        # Truthy/falsy inline spellings refuse on the long arm
        # before any store; on the short arm they stay unread.
        for spelled in (1, 0, "inline"):
            dest = fresh_string()
            dest.inline = spelled
            with self.assertRaises(ValueError):
                string_range_fill(dest, b"0123456789abcdef")
            self.assertEqual(dest.size, 0)
            self.assertEqual(bytes(dest.buffer), bytes(16))
            string_range_fill(dest, b"hi")
            self.assertEqual(dest.data, b"hi")
            self.assertIs(dest.inline, spelled)
        dest = fresh_string()
        dest.abandoned_heap_buffer = "no"
        with self.assertRaises(ValueError):
            string_range_fill(dest, b"0123456789abcdef")
        self.assertEqual(dest.size, 0)

    def test_strided_memoryview_refused(self):
        strided = memoryview(b"hxix")[::2]  # compacts to b"hi"
        dest = fresh_string()
        with self.assertRaises(TypeError):
            string_range_fill(dest, strided)
        self.assertEqual(dest.size, 0)
        with self.assertRaises(TypeError):
            StringObject(buffer=strided)
        dest = fresh_string()
        string_range_fill(dest, memoryview(b"hi"))
        self.assertEqual(dest.data, b"hi")
        self.assertEqual(StringObject(buffer=memoryview(b"hi")).buffer,
                         bytearray(b"hi"))

    def test_multi_dimensional_memoryview_refused(self):
        # A 2-D cast is C-contiguous, so it slipped past the
        # strided check and bytes()/bytearray() flattened it
        # into a range/buffer nobody stored flat.
        flat = memoryview(b"hi").cast("B", [1, 2])
        dest = fresh_string()
        with self.assertRaises(TypeError):
            string_range_fill(dest, flat)
        self.assertEqual(dest.size, 0)
        with self.assertRaises(TypeError):
            StringObject(buffer=flat)
        with self.assertRaises(TypeError):
            string_range_fill(fresh_string(),
                              memoryview(b"h").cast("B", []))
        dest = fresh_string()
        string_range_fill(dest, memoryview(b"hi"))
        self.assertEqual(dest.data, b"hi")

    def test_subclass_buffer_refused_instead_of_spelled_area(self):
        # bytearray() reads a subclass through __buffer__, so a
        # spelled buffer installed bytes the object never held as
        # its writable area; the fill source already refuses the
        # same spellings.
        class BufferLie(bytes):
            def __buffer__(self, flags):
                return memoryview(b"999,")

        class BytearrayLie(bytearray):
            def __buffer__(self, flags):
                return memoryview(b"999,")

        class PlainSubclass(bytes):
            pass

        for bad in (BufferLie(b"hi"), BytearrayLie(b"hi"),
                    PlainSubclass(b"hi")):
            with self.assertRaises(TypeError):
                StringObject(buffer=bad)
        self.assertEqual(StringObject(buffer=b"hi").buffer,
                         bytearray(b"hi"))
        self.assertEqual(StringObject(buffer=bytearray(b"hi")).buffer,
                         bytearray(b"hi"))

    def test_deleted_modelled_fields_refuse(self):
        # A field deleted after construction crashed raw with
        # AttributeError on the buffer/flag/size reads; it is a
        # malformed spelling and refuses with ValueError, like
        # the exact-type refusals above.
        for field, source in (("buffer", b"ab"),
                              ("buffer", b"x" * 20),
                              ("inline", b"x" * 20),
                              ("abandoned_heap_buffer", b"x" * 20)):
            dest = fresh_string()
            delattr(dest, field)
            with self.assertRaises(ValueError):
                string_range_fill(dest, source)
        for field in ("buffer", "size"):
            dest = fresh_string()
            string_range_fill(dest, b"ab")
            delattr(dest, field)
            with self.assertRaises(ValueError):
                dest.data
            with self.assertRaises(ValueError):
                dest.terminator
        # Unread arms stay unread: the short path never reads
        # the inline/abandoned flags, and the fill stores size
        # (and, on the long path, capacity) rather than reading
        # the previous value.
        dest = fresh_string()
        del dest.inline
        del dest.abandoned_heap_buffer
        del dest.size
        string_range_fill(dest, b"ab")
        self.assertEqual(dest.data, b"ab")
        dest = fresh_string()
        del dest.capacity
        del dest.size
        string_range_fill(dest, b"x" * 20)
        self.assertEqual(dest.data, b"x" * 20)

class TestReaderBufferShape1845(unittest.TestCase):
    def test_mutated_buffer_refused_by_readers(self):
        # data/terminator read the exact stored bytearray the
        # fill requires: surrogate/list/int/bytes spellings in
        # the buffer slot refuse instead of spelling data or
        # crashing raw; an exact buffer reads unchanged.
        for bad in ("\ud800", [104, 105, 0], 5, None, b"hi\x00"):
            dest = StringObject(buffer=bytearray(b"hi\x00"),
                                size=2, capacity=15)
            dest.buffer = bad
            with self.assertRaises(ValueError):
                dest.data
            with self.assertRaises(ValueError):
                dest.terminator
        dest = StringObject(buffer=bytearray(b"hi\x00"),
                            size=2, capacity=15)
        self.assertEqual(dest.data, b"hi")
        self.assertEqual(dest.terminator, 0)


if __name__ == "__main__":
    unittest.main()
