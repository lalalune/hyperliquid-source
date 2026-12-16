"""Tests for the node #115 three-array string teardown model
(routine 0x5d54fc0, RE-001 work item).

Each test pins one observable of the binary behavior: the A, B, C
order, the short-string skip, the capacity + 1 heap size, the
null-begin skip, the empty-but-non-null buffer free, and the
no-write-back property (the model returns only frees; the holder
triples are never mutated).
"""

import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from three_array_string_teardown_54fc0_115 import teardown


def empty_holder():
    return {name: (False, [], 0) for name in ("A", "B", "C")}


def test_all_null_vectors_free_nothing():
    assert teardown(empty_holder()) == []


def test_order_is_a_then_b_then_c():
    holder = empty_holder()
    holder["A"] = (True, [(True, 10)], 32)
    holder["B"] = (True, [(True, 20)], 32)
    holder["C"] = (True, [(True, 30)], 32)
    assert teardown(holder) == [
        ("elem", "A", 0, 11), ("buffer", "A", 32),
        ("elem", "B", 0, 21), ("buffer", "B", 32),
        ("elem", "C", 0, 31), ("buffer", "C", 32),
    ]


def test_short_strings_free_nothing_but_buffer_still_freed():
    holder = empty_holder()
    holder["A"] = (True, [(False, 0), (False, 0)], 64)
    assert teardown(holder) == [("buffer", "A", 64)]


def test_mixed_heap_and_short_elements_in_order():
    holder = empty_holder()
    holder["B"] = (True, [(False, 0), (True, 5), (False, 0), (True, 0)], 128)
    assert teardown(holder) == [
        ("elem", "B", 1, 6), ("elem", "B", 3, 1), ("buffer", "B", 128),
    ]


def test_heap_size_is_capacity_plus_one():
    holder = empty_holder()
    holder["C"] = (True, [(True, 15), (True, 16)], 64)
    assert teardown(holder) == [
        ("elem", "C", 0, 16), ("elem", "C", 1, 17), ("buffer", "C", 64),
    ]


def test_empty_but_non_null_vector_still_frees_its_buffer():
    holder = empty_holder()
    holder["A"] = (True, [], 96)
    holder["C"] = (True, [], 0)
    assert teardown(holder) == [("buffer", "A", 96), ("buffer", "C", 0)]


def test_null_begin_with_elements_is_rejected():
    holder = empty_holder()
    holder["B"] = (False, [(True, 3)], 32)
    try:
        teardown(holder)
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError")


def test_capacities_read_at_qword_width():
    holder = empty_holder()
    holder["A"] = (True, [(True, (1 << 64) + 7), (False, True),
                          (True, -1)], (1 << 64) + 96)
    assert teardown(holder) == [("elem", "A", 0, 8),
                                ("elem", "A", 2, 0),
                                ("buffer", "A", 96)]
    # A null vector's capacity_bytes is never read.
    holder = empty_holder()
    holder["B"] = (False, [], True)
    assert teardown(holder) == []


def test_holder_is_not_mutated():
    holder = empty_holder()
    holder["A"] = (True, [(True, 7)], 32)
    before = {k: (v[0], list(v[1]), v[2]) for k, v in holder.items()}
    teardown(holder)
    after = {k: (v[0], list(v[1]), v[2]) for k, v in holder.items()}
    assert before == after

def test_exact_shapes_refused():
    class Q(int):
        pass

    class D(dict):
        pass

    def with_a(vector):
        holder = empty_holder()
        holder["A"] = vector
        return holder

    for fn, label in [
        (lambda: teardown(with_a((True, [(True, Q(10))], 32))),
         "int-subclass capacity did not raise"),
        (lambda: teardown(with_a((True, [], Q(32)))),
         "int-subclass capacity_bytes did not raise"),
        (lambda: teardown(D(empty_holder())),
         "dict-subclass holder did not raise"),
        (lambda: teardown(with_a((1, [], 32))),
         "non-bool begin_present did not raise"),
        (lambda: teardown(with_a((True, [(1, 10)], 32))),
         "non-bool is_heap did not raise"),
        (lambda: teardown(with_a((True, "ab", 32))),
         "string elements did not raise"),
        (lambda: teardown(with_a((True, [[True, 10]], 32))),
         "list element did not raise"),
    ]:
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError(label)



class ThreeArrayStringTeardown54fc0115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'tools', 'three_array_string_teardown_54fc0_115.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        with self.assertRaises(ValueError):
            tool._qword(123, 5)
        with self.assertRaises(ValueError):
            tool.teardown([])
        holder = {"A": (True, [(True, 10), (False, "x")], 64), "B": (False, [], "unread"), "C": (True, [], 32)}
        self.assertEqual(tool.teardown(holder), [("elem", "A", 0, 11), ("buffer", "A", 64), ("buffer", "C", 32)])
        tool._exact_tables()
