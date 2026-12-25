"""Regression tests for the slot-5 PrepareOptions copy-in from a null
source shared_ptr in tools/composite_env_wrapper_115.py.

Binary evidence (`wslot5-5fd7560.objdump.txt`):
- 0x5fd7594 / 0x5fd759b: only the target's object pointers are tested.
- 0x5fd7601..0x5fd7608: the source pair is loaded and its object stored
  with no null test on the source object.
- 0x5fd7611 `test %r13,%r13; je 5fd7627`: a null source control skips
  only the use-count bump, not the release that follows.
- 0x5fd7627..0x5fd7636: a non-null old control is released through
  0x5d350c0 and the null source control is stored at +0x30.
- 0x5fd7649..0x5fd7681: the same sequence for +0x38/+0x40.
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from composite_env_wrapper_115 import (  # noqa: E402
    CompositeEnvWrapper, ControlBlock, Env, SharedPtr)


def prepare(target):
    return CompositeEnvWrapper().prepare_options(target, options=None)


class NullSourceReleaseTests(unittest.TestCase):
    def test_last_reference_is_disposed_and_slot_nulled(self):
        for slot in ("sp_a", "sp_b"):
            with self.subTest(slot=slot):
                stale = ControlBlock(use=1, weak=1)
                target = Env(wrapped=Env(),
                             **{slot: SharedPtr(None, stale)})
                prepare(target)
                self.assertEqual(stale.counts, 0)
                self.assertEqual(
                    (stale.dispose_calls, stale.destroy_calls), (1, 1))
                self.assertIsNone(getattr(target, slot).obj)
                self.assertIsNone(getattr(target, slot).control)

    def test_shared_reference_is_decremented_once(self):
        for slot in ("sp_a", "sp_b"):
            with self.subTest(slot=slot):
                stale = ControlBlock(use=3, weak=1)
                target = Env(wrapped=Env(),
                             **{slot: SharedPtr(None, stale)})
                prepare(target)
                self.assertEqual((stale.use, stale.weak), (2, 1))
                self.assertFalse(stale.disposed)
                self.assertIsNone(getattr(target, slot).control)

    def test_both_spellings_of_a_null_source_agree(self):
        results = []
        for source in (None, SharedPtr(None, None)):
            stale = ControlBlock(use=2, weak=1)
            target = Env(wrapped=Env(sp_a=source),
                         sp_a=SharedPtr(None, stale))
            events = prepare(target)
            results.append((events, stale.counts, target.sp_a.control))
        self.assertEqual(results[0], results[1])

    def test_live_target_object_is_left_alone(self):
        live = ControlBlock(use=1, weak=1)
        target = Env(wrapped=Env(), sp_a=SharedPtr("live", live))
        prepare(target)
        self.assertEqual(live.counts, 0x100000001)
        self.assertIs(target.sp_a.control, live)

    def test_missing_target_and_source_stay_null(self):
        target = Env(wrapped=Env())
        self.assertEqual(prepare(target),
                         ["wrapped-kept", "base-prepare-options"])
        self.assertIsNone(target.sp_a)
        self.assertIsNone(target.sp_b)


if __name__ == "__main__":
    unittest.main()
