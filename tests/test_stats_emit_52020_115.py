"""Tests for the node #115 statistics-emit model (0x5d52020).

Target-grounded expectations: the null gate, the produce
argument order, the exact emit argument list, the SSO disposal
rule, and the input guards. Run from the repository root:

    python3 tests/test_stats_emit_52020_115.py
"""

import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from stats_emit_52020_115 import (EMIT_LEVEL, FILE_STRING,
                                  FORMAT_STRING, TempString, stats_emit)

CHECKS = []


def check(name, condition):
    if not condition:
        raise AssertionError("failed: %s" % name)
    CHECKS.append(name)


def run(obj, produce, emit):
    events = []
    result = stats_emit(obj, produce, emit, events)
    return result, events


def main():
    calls = []

    def produce(slot, field):
        calls.append(("produce", slot, field))
        return TempString("heap-ptr", 7, False)

    def emit(level, field_addr, fmt, file, temp_ptr):
        calls.append(("emit", level, field_addr, fmt, file, temp_ptr))

    # 1. Null +0x548 slot: nothing else happens.
    result, events = run({"ptr_0x548": None, "field_0x360": "sink"},
                         produce, emit)
    check("null slot returns", result == "returned")
    check("null slot events", events == ["early-return: +0x548 slot null"])
    check("null slot makes no calls", calls == [])

    # 2. Heap temp: produce, emit, delete with capacity + 1.
    calls.clear()
    result, events = run({"ptr_0x548": "field-obj", "field_0x360": "sink"},
                         produce, emit)
    check("heap path returns", result == "returned")
    check("heap path events",
          events == ["produce called (vtable slot 0xe8)", "emit called",
                     "delete temp pointer size 8"])
    check("produce argument order",
          calls[0] == ("produce", "temp-slot", "field-obj"))
    check("emit argument list",
          calls[1] == ("emit", 1, "object+0x360",
                       "[%s:774] STATISTICS:\n %s",
                       "db/db_impl/db_impl.cc", "heap-ptr"))
    check("emit level constant", EMIT_LEVEL == 1)
    check("emit format constant",
          FORMAT_STRING == "[%s:774] STATISTICS:\n %s")
    check("emit file constant", FILE_STRING == "db/db_impl/db_impl.cc")

    # 3. Inline temp: produce and emit, no delete.
    def produce_inline(slot, field):
        calls.append(("produce-inline", slot, field))
        return TempString("temp+0x10", 99, True)

    calls.clear()
    result, events = run({"ptr_0x548": "field-obj", "field_0x360": "sink"},
                         produce_inline, emit)
    check("inline path events",
          events == ["produce called (vtable slot 0xe8)", "emit called",
                     "temp inline: no free"])
    check("inline capacity ignored",
          all("size 100" not in e for e in events))

    # 4. Heap temp with capacity 0: delete size is 1, not 0.
    def produce_cap0(slot, field):
        return TempString("heap-ptr", 0, False)

    _r, events = run({"ptr_0x548": "field-obj", "field_0x360": "sink"},
                     produce_cap0, emit)
    check("cap-0 delete size 1", events[-1] == "delete temp pointer size 1")

    # 5. Input guards: null object raises, before any call.
    calls.clear()
    try:
        stats_emit(None, produce, emit, [])
        check("null object raises", False)
    except ValueError:
        check("null object raises", True)
    check("null object makes no calls", calls == [])

    # 6. Throwing emit: the landing pad disposes the temp
    # and unwinding resumes, for heap and inline temps.
    def emit_throw(level, field_addr, fmt, file, temp_ptr):
        raise RuntimeError("emit failed")

    for produce_fn, disposal in (
            (produce, "delete temp pointer size 8"),
            (produce_inline, "temp inline: no free")):
        events = []
        try:
            stats_emit({"ptr_0x548": "field-obj",
                        "field_0x360": "sink"},
                       produce_fn, emit_throw, events)
            check("throwing emit propagates", False)
        except RuntimeError:
            check("throwing emit propagates", True)
        check("throwing emit disposes the temp: %s" % disposal,
              events == ["produce called (vtable slot 0xe8)",
                         disposal])

    # 7. Capacity is a qword: wide values wrap, capacity -1 frees
    # size 0, and an inline temp's capacity is never read.
    def produce_wide(slot, field):
        return TempString("heap-ptr", (1 << 64) + 7, False)

    _r, events = run({"ptr_0x548": "field-obj", "field_0x360": "sink"},
                     produce_wide, emit)
    check("wide capacity wraps to delete size 8",
          events[-1] == "delete temp pointer size 8")

    def produce_neg(slot, field):
        return TempString("heap-ptr", -1, False)

    _r, events = run({"ptr_0x548": "field-obj", "field_0x360": "sink"},
                     produce_neg, emit)
    check("capacity -1 wraps to delete size 0",
          events[-1] == "delete temp pointer size 0")

    def produce_inline_bool(slot, field):
        return TempString("temp+0x10", True, True)

    _r, events = run({"ptr_0x548": "field-obj", "field_0x360": "sink"},
                     produce_inline_bool, emit)
    check("inline capacity never read",
          events[-1] == "temp inline: no free")

    for temp, disposal in (
            (TempString("temp+0x10", 99, False),
             "temp inline: no free"),
            (TempString("heap-ptr", 7, True),
             "delete temp pointer size 8"),
            (TempString("heap-ptr", (1 << 64) - 1, False),
             "delete temp pointer size 0")):
        _r, events = run({"ptr_0x548": "field-obj",
                          "field_0x360": "sink"},
                         lambda slot, field, t=temp: t, emit)
        check("disposal by pointer comparison: %s" % disposal,
              events[-1] == disposal)
    calls.clear()
    try:
        run({"ptr_0x548": "field-obj", "field_0x360": "sink"},
            lambda slot, field: TempString("heap-ptr", True, False),
            emit)
        check("bool capacity raises", False)
    except ValueError:
        check("bool capacity raises", True)
    check("capacity is read after emit", len(calls) == 1)
    print("%d checks pass" % len(CHECKS))



class StatsEmit52020115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'tools', 'stats_emit_52020_115.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        with self.assertRaises(ValueError):
            tool.TempString("t", 0, "false")
        with self.assertRaises(ValueError):
            tool.stats_emit([], lambda *a: None, lambda *a: None, [])
        with self.assertRaises(ValueError):
            tool.stats_emit({"ptr_0x548": None}, lambda *a: None, lambda *a: None, ())
        with self.assertRaises(ValueError):
            tool.stats_emit({"ptr_0x548": None}, "x", lambda *a: None, [])
        events = []
        self.assertEqual(tool.stats_emit({"ptr_0x548": None}, lambda *a: None, lambda *a: None, events), "returned")
        self.assertEqual(events, ["early-return: +0x548 slot null"])
        tool._exact_tables()


if __name__ == "__main__":
    main()
