"""Standalone tests for tools/lazy_materialize_predicate_115.py.

Run with: python3 tests/test_lazy_materialize_predicate_115.py
"""
import importlib.util
import pathlib
import unittest

_TOOL = (pathlib.Path(__file__).resolve().parent.parent
         / "tools" / "lazy_materialize_predicate_115.py")
_spec = importlib.util.spec_from_file_location(
    "lazy_materialize_predicate_115", _TOOL)
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)


class IntSubclass(int):
    """An int subclass must not alias a native byte/qword field."""


def _elt(**overrides):
    elt = {"flag": 0, "p78": 0, "p08": 0}
    elt.update(overrides)
    return elt


def _result(value=7):
    return {k: value for k in ("f58", "f68", "f48", "f40", "f78")}


class ExactIntFieldTests(unittest.TestCase):
    def test_int_subclass_flag_rejected(self):
        with self.assertRaises(ValueError):
            mod.lazy_materialize_predicate(
                {}, _elt(flag=IntSubclass(0)),
                lambda obj, elt: (0, None))

    def test_int_subclass_p78_rejected(self):
        with self.assertRaises(ValueError):
            mod.lazy_materialize_predicate(
                {}, _elt(p78=IntSubclass(0)),
                lambda obj, elt: (0, None))

    def test_int_subclass_status_rejected_and_marks_attempt(self):
        elt = _elt()
        with self.assertRaises(ValueError):
            mod.lazy_materialize_predicate(
                {}, elt, lambda obj, e: (IntSubclass(0), None))
        self.assertEqual(elt["flag"], 1)

    def test_int_subclass_copy_field_rejected(self):
        with self.assertRaises(ValueError):
            mod.lazy_materialize_predicate(
                {}, _elt(),
                lambda obj, elt: (0, _result(IntSubclass(7))))

    def test_bool_still_rejected(self):
        with self.assertRaises(ValueError):
            mod.lazy_materialize_predicate(
                {}, _elt(flag=True), lambda obj, elt: (0, None))

    def test_exact_int_success_path_unchanged(self):
        elt = _elt()
        got = mod.lazy_materialize_predicate(
            {}, elt, lambda obj, e: (0, _result()))
        self.assertEqual(got, 1)
        self.assertEqual(elt["flag"], 1)
        for field in ("f80", "f88", "f90", "f98", "fa0"):
            self.assertEqual(elt[field], 7)

    def test_exact_int_error_path_unchanged(self):
        elt = _elt(p08=0xFF)
        calls = []
        got = mod.lazy_materialize_predicate(
            {}, elt, lambda obj, e: (1, None), calls)
        self.assertEqual(got, 0)
        self.assertEqual(elt["flag"], 1)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["status"], 1)


class StrSubclassKeyTests(unittest.TestCase):
    def test_str_subclass_elt_keys_rejected(self):
        class S(str):
            pass

        elt = {S("flag"): 0, S("p78"): 0, S("p08"): 0}
        with self.assertRaises(ValueError):
            mod.lazy_materialize_predicate(
                {}, elt, lambda obj, e: (0, None))

    def test_str_subclass_result_keys_rejected(self):
        class S(str):
            pass

        result = {S(k): 7 for k in ("f58", "f68", "f48", "f40", "f78")}
        with self.assertRaises(ValueError):
            mod.lazy_materialize_predicate(
                {}, _elt(), lambda obj, e: (0, result))

    def test_str_subclass_error_target_key_ignored(self):
        class S(str):
            pass

        calls = []
        got = mod.lazy_materialize_predicate(
            {S("error_target"): "x"}, _elt(p08=0xFF),
            lambda obj, e: (1, None), calls)
        self.assertEqual(got, 0)
        self.assertIsNone(calls[0]["target"])




    def test_zero_qword_result_pointer_treated_as_null(self):
        # 0x5f77222/0x5f77226: null result qword (0 or 1 << 64) returns 0 with flag=1.
        for null_ptr in (0, 1 << 64):
            elt = {"flag": 0, "p78": 0, "p08": 0}
            res = mod.lazy_materialize_predicate({}, elt, lambda o, e: (0, null_ptr))
            self.assertEqual(res, 0)
            self.assertEqual(elt["flag"], 1)
            self.assertNotIn("f80", elt)


if __name__ == "__main__":
    unittest.main()
