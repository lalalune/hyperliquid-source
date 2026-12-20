"""Manager-op exactness guards for the registry dispatch model."""
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import registry_factory_dispatch_115 as subject

MANAGER = 0x5FEFA50


class ManagerOpTests(unittest.TestCase):
    def test_bool_and_float_ops_do_not_alias(self):
        dest = [None]
        with self.assertRaisesRegex(ValueError, "pinned op"):
            subject.manager_op(MANAGER, dest, ["functor"], True)
        with self.assertRaisesRegex(ValueError, "pinned op"):
            subject.manager_op(MANAGER, dest, ["functor"], 0.0)
        self.assertEqual(dest, [None])

    def test_unknown_op_and_manager_refused_before_store(self):
        dest = [None]
        with self.assertRaisesRegex(ValueError, "pinned op"):
            subject.manager_op(MANAGER, dest, [None], 99)
        with self.assertRaisesRegex(ValueError, "unknown manager"):
            subject.manager_op(0x1234, dest, [None], 0)
        self.assertEqual(dest, [None])

    def test_cells_validated_and_pinned_ops_still_run(self):
        with self.assertRaisesRegex(ValueError, "one-element"):
            subject.manager_op(MANAGER, (None,), [None], 0)
        with self.assertRaisesRegex(ValueError, "one-element"):
            subject.manager_op(MANAGER, [None], [], 1)
        dest = [None]
        self.assertEqual(subject.manager_op(MANAGER, dest, [None], 0), 0)
        self.assertEqual(dest, [subject.MANAGER_TYPEINFO[MANAGER]])
        self.assertEqual(
            subject.manager_op(MANAGER, dest, ["functor"], 1), 0)
        self.assertEqual(dest, ["functor"])
        self.assertEqual(subject.manager_op(MANAGER, dest, [], 2), 0)
        self.assertEqual(subject.manager_op(MANAGER, dest, [], 3), 0)
        self.assertEqual(dest, ["functor"])


if __name__ == "__main__":
    unittest.main()
