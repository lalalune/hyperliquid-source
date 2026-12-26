#!/usr/bin/env python3
import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location(
    "systemclock_installers_115", os.path.join(ROOT, "tools", "systemclock_installers_115.py"))
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)


class CtorCleanupTest(unittest.TestCase):
    def test_successful_ctor_keeps_copy(self):
        ctrl = mod.ControlBlock(use=1, weak=1)
        wrapped = mod.SharedPtr(object(), ctrl)
        clock = mod.EmulatedClock.ctor_c1(
            wrapped, 0, lambda v: (0, 12345))
        self.assertEqual(clock.seeded, 12345)
        self.assertEqual(ctrl.use, 2)

    def test_throwing_seed_releases_copy(self):
        ctrl = mod.ControlBlock(use=1, weak=1)
        wrapped = mod.SharedPtr(object(), ctrl)
        def boom(v):
            raise RuntimeError("seed failed")
        with self.assertRaises(RuntimeError):
            mod.EmulatedClock.ctor_c1(wrapped, 0, boom)
        self.assertEqual(ctrl.use, 1)


class ModeByteTest(unittest.TestCase):
    def test_mode_stored_as_byte(self):
        clock = mod.EmulatedClock(mode=0x1FF)
        self.assertEqual((clock.mode, clock.mode_dup), (0xFF, 0xFF))


class BufferFreedTest(unittest.TestCase):
    def test_first_append_frees_nothing(self):
        vec = mod.OptionsVector()
        vec.append("a", 1, 2)
        self.assertFalse(vec.buffer_freed)

    def test_grow_and_destroy_free_real_buffer(self):
        vec = mod.OptionsVector()
        vec.append("a", 1, 2)
        vec.append("b", 3, 4)
        self.assertTrue(vec.buffer_freed)
        vec2 = mod.OptionsVector()
        vec2.append("a", 1, 2)
        vec2.destroy()
        self.assertTrue(vec2.buffer_freed)


if __name__ == "__main__":
    unittest.main()
