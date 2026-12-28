import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "iterator_vtable_tail", tools / "iterator_vtable_tail.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PinnedMgrPartialTest(unittest.TestCase):
    def test_failed_child_rolls_back_whole_update(self):
        m = _load()
        mgr = m.PinnedIteratorsManager(True)
        for cls in (m.MergingIterator, m.CompactionMergingIterator):
            a = m.BlockBasedTableIterator(m.BlockIter())
            c = m.BlockBasedTableIterator(m.BlockIter())
            owner = cls([a, None, c])
            with self.assertRaises(KeyError):
                owner.set_pinned_iters_mgr(mgr)
            self.assertIsNone(owner.pinned_mgr)
            self.assertIsNone(a.pinned_mgr)
            self.assertIsNone(c.pinned_mgr)

    def test_all_children_still_receive_mgr(self):
        m = _load()
        mgr = m.PinnedIteratorsManager(True)
        for cls in (m.MergingIterator, m.CompactionMergingIterator):
            a = m.BlockBasedTableIterator(m.BlockIter())
            c = m.BlockBasedTableIterator(m.BlockIter())
            owner = cls([a, c])
            owner.set_pinned_iters_mgr(mgr)
            self.assertIs(owner.pinned_mgr, mgr)
            self.assertIs(a.pinned_mgr, mgr)
            self.assertIs(c.pinned_mgr, mgr)


if __name__ == "__main__":
    unittest.main()
