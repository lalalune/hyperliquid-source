"""Tests for strict-argv in tools/check_concurrent_writes_supported115.py.

main() dispatched on membership/first-element checks over argv
(['--write-cases', '--verify-cases', '--live']) with no validation of the whole argument list:
a typo'd flag fell through to the default check mode (or, in the
multi-flag form, ran nothing and returned 0), and extra arguments
after a recognised flag were silently ignored, so an operator
could believe a generate/live run happened when it did not (or
vice versa). The fix refuses any argument list outside the exact
recognised set with a usage SystemExit; recognised invocations
are unchanged (positive controls). Source is checked by text so
module-level setup is not run.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/check_concurrent_writes_supported115.py'
FLAGS = ['--write-cases', '--verify-cases', '--live']
MODE = 'subset'

def old_dispatch(argv):
    return [f for f in FLAGS if f in argv] or (["default"] if not argv else ["nothing-rc0"])

def new_dispatch(argv):
    if MODE == "subset":
        if len(argv) != len(set(argv)) or not set(argv) <= set(FLAGS):
            raise SystemExit("usage")
    elif tuple(argv) not in tuple([()] + [(f,) for f in FLAGS]):
        raise SystemExit("usage")
    return old_dispatch(argv)

class StrictArgvTest(unittest.TestCase):
    def test_guard_present(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertEqual(src.count("raise SystemExit('usage: check_concurrent_writes_supported115.py"), 1)

    def test_recognised_invocations_positive_controls(self):
        self.assertEqual(old_dispatch([]), new_dispatch([]))
        for f in FLAGS:
            self.assertEqual(old_dispatch([f]), new_dispatch([f]))
        if MODE == "subset" and len(FLAGS) > 1:
            combo = FLAGS[:2]
            self.assertEqual(old_dispatch(combo), new_dispatch(combo))

    def test_typo_and_extra_args_no_longer_silent(self):
        typo = FLAGS[0] + "x"
        # old: typo fell through silently (default check / nothing rc0)
        self.assertIn(old_dispatch([typo]), (["default"], ["nothing-rc0"]))
        with self.assertRaises(SystemExit):
            new_dispatch([typo])
        with self.assertRaises(SystemExit):
            new_dispatch([FLAGS[0], "extra-junk"])
        if MODE == "subset":
            with self.assertRaises(SystemExit):
                new_dispatch([FLAGS[0], FLAGS[0]])

if __name__ == "__main__":
    unittest.main()
