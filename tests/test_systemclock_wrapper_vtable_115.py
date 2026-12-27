#!/usr/bin/env python3
"""Regression tests for tools/systemclock_wrapper_vtable_115.py default clock and TimeToString."""
import importlib.util
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
_spec = importlib.util.spec_from_file_location(
    "systemclock_wrapper_vtable_115", os.path.join(ROOT, "tools", "systemclock_wrapper_vtable_115.py"))
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)



class DefaultClock(unittest.TestCase):
    def test_accessor_returns_the_process_default(self):
        self.assertIs(mod.default_clock_accessor(),
                      mod.default_clock_accessor())

    def test_prepare_options_installs_the_same_default(self):
        a, b = mod.SystemClockWrapper(), mod.SystemClockWrapper()
        a.call_slot(5, {})
        b.call_slot(5, {})
        self.assertIs(a.target, b.target)


class TimeToString(unittest.TestCase):
    def test_wrapped_slot_gets_status_and_this(self):
        seen = {}

        class Recorder(mod.Clock):
            def __init__(self):
                super().__init__(
                    {25: lambda *args: seen.setdefault("args", args)}, {})

        wrapper = mod.SystemClockWrapper(Recorder())
        wrapper.call_slot(25, "STATUS")
        self.assertEqual(seen["args"], ("STATUS", wrapper))

    def test_nested_wrapper_forwards_itself(self):
        seen = {}

        class Recorder(mod.Clock):
            def __init__(self):
                super().__init__(
                    {25: lambda *args: seen.setdefault("args", args)}, {})

        inner = mod.SystemClockWrapper(Recorder())
        outer = mod.SystemClockWrapper(inner)
        outer.call_slot(25, "STATUS")
        self.assertEqual(seen["args"], ("STATUS", inner))

    def test_posix_target_still_answers(self):
        wrapper = mod.SystemClockWrapper(mod.PosixClock())
        self.assertEqual(wrapper.call_slot(25, "STATUS"),
                         "PosixClock time")


if __name__ == "__main__":
    unittest.main()
