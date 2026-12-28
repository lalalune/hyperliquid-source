#!/usr/bin/env python3
"""Aliased heap pointers in the element teardown model 0x5d516f0 (#115).

Two fields naming one heap allocation would emit its sized delete
twice. The model refuses that shape instead of returning a
double-delete sequence; distinct pointers tear down as before.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from element_teardown_115 import destroy_loop_vector, element_teardown  # noqa: E402


def _string(ptr, cap_addr):
    return {"ptr": ptr, "cap": 0x1F, "cap_addr": cap_addr}


def _object():
    return {
        "string_0x160": _string(0x100000, 0x900000),
        "string_0x138": _string(0x100000, 0x900010),
        "vector_0x110": {"begin": 0, "cap": 0},
        "vector_0xf8": {"begin": 0, "cap": 0},
        "vector_0xe0": {"begin": 0, "end": 0, "cap": 0, "elements": []},
        "vector_0xc8": {"begin": 0, "end": 0, "cap": 0, "elements": []},
        "list_0xa8": {"head": 0, "nodes": {}},
        "vector_0x80": {"begin": 0, "end": 0, "cap": 0, "elements": []},
        "string_0x28": {"ptr": 0x9A0000, "cap": 0, "cap_addr": 0x9A0000},
        "string_0x08": {"ptr": 0x9B0000, "cap": 0, "cap_addr": 0x9B0000},
    }


class AliasedDeleteTest(unittest.TestCase):
    def test_same_heap_pointer_in_two_fields_refused(self):
        with self.assertRaises(ValueError):
            element_teardown(_object())

    def test_distinct_heap_pointers_unchanged(self):
        obj = _object()
        obj["string_0x138"] = _string(0x110000, 0x900010)
        self.assertEqual(element_teardown(obj)["deletes"],
                         [(0x100000, 0x20), (0x110000, 0x20)])

    def test_loop_element_aliasing_array_buffer_refused(self):
        with self.assertRaises(ValueError):
            destroy_loop_vector(
                {"begin": 0x200000, "end": 0x200028, "cap": 0x200040,
                 "elements": [{"string_0x08": _string(0x200000, 0x900000)}]},
                0x28, ("string_0x08",))


if __name__ == "__main__":
    unittest.main()
