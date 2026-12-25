#!/usr/bin/env python3
"""Numeric-alias qword bases/pointers in filter_pass + element_reset (#115).

Both models read a qword pointer (the filter pass's element base, the
reset's string-buffer pointer) but let a bool/float/Decimal/Fraction/
complex/int-subclass spelling through: True/1.0 hash and compare equal
to base 1, so the filter loaded an element filed under a base the slot
never held, and 0.0/False spelled a live heap token instead of the
null buffer, so the reset recorded a delete of a non-pointer. Exact
integers (masked at qword width) and opaque non-numeric tokens are
unchanged.
"""
import importlib.util
import pathlib
import unittest
from decimal import Decimal
from fractions import Fraction

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FILTER = load("filter_pass_115")
RESET = load("element_reset_115")


def filter_obj(slot_base, elements):
    return FILTER.PassObject(
        cursor=1,
        inline_slots=[(1, slot_base)],
        heap_slots=[],
        elements=elements,
    )


def element():
    return FILTER.Element(7, 8, 16, 24, 32)


class FilterBaseAliasTest(unittest.TestCase):
    def test_exact_base_control(self):
        obj = filter_obj(1, {(1, 0): element()})
        FILTER.filter_pass(obj, lambda *args: False)
        self.assertEqual(obj.scan_records, [(0, 7)])

    def test_wide_base_wraps_to_qword(self):
        obj = filter_obj((1 << 64) + 1, {(1, 0): element()})
        FILTER.filter_pass(obj, lambda *args: False)
        self.assertEqual(obj.scan_records, [(0, 7)])

    def test_numeric_alias_slot_base_refused(self):
        for alias in (True, 1.0, Decimal(1), Fraction(1), 1 + 0j):
            obj = filter_obj(alias, {(1, 0): element()})
            with self.assertRaises(ValueError):
                FILTER.filter_pass(obj, lambda *args: False)
            self.assertEqual(obj.scan_records, [])

    def test_numeric_alias_element_key_refused(self):
        for alias in (True, 1.0, Decimal(1), Fraction(1), 1 + 0j):
            obj = filter_obj(1, {(alias, 0): element()})
            with self.assertRaises(ValueError):
                FILTER.filter_pass(obj, lambda *args: False)
            self.assertEqual(obj.scan_records, [])

    def test_opaque_token_base_still_works(self):
        token = object()
        obj = filter_obj(token, {(token, 0): element()})
        FILTER.filter_pass(obj, lambda *args: False)
        self.assertEqual(obj.scan_records, [(0, 7)])


def reset_obj(ptr):
    embedded = RESET.string_field(RESET.EMBEDDED, 0)
    return {
        "dword_0x00": 1, "buf_0x08": bytearray(b"x"), "qword_0x10": 1,
        "field_0x20": 9, "buf_0x28": bytearray(b"x"), "qword_0x30": 1,
        "block_0x48": bytearray(0x38),
        "array_0x80": {"elements": [{"field": RESET.string_field(ptr, 4)}],
                       "live": 1},
        "list_0xa8": {"head": None, "field_0xb0": None,
                      "field_0xb8": None, "field_0xc0": 0},
        "array_0xc8": {"elements": [], "live": 0},
        "array_0xe0": {"elements": [], "live": 0},
        "field_0xf8": 0, "field_0x100": 0, "field_0x110": 0,
        "field_0x118": 0, "field_0x128": 0, "field_0x130": 0,
        "field_0x134": 0, "field_0x140": 0,
        "buf_0x138": bytearray(b"x"), "field_0x158": 0,
        "field_0x15c": 0, "field_0x168": 0, "buf_0x160": bytearray(b"x"),
        "_embedded": embedded,
    }


class ResetPtrAliasTest(unittest.TestCase):
    def test_null_and_heap_controls(self):
        for ptr, deletes in ((None, []), (0, []), (1 << 64, []),
                             ("heap", [("heap", 5)])):
            obj = reset_obj(ptr)
            result = RESET.element_reset(obj, lambda arg: None)
            self.assertEqual(result["deletes"], deletes)

    def test_numeric_alias_ptr_refused_before_stores(self):
        for alias in (False, 0.0, True, 1.0, Decimal(0), Fraction(0), 0j):
            obj = reset_obj(alias)
            with self.assertRaises(ValueError):
                RESET.element_reset(obj, lambda arg: None)
            # Preflight: no head scalar was cleared.
            self.assertEqual(obj["dword_0x00"], 1)
            self.assertEqual(obj["array_0x80"]["live"], 1)


if __name__ == "__main__":
    unittest.main()
