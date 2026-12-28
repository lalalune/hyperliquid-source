import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "fragmented_tombstone_iterator_115", tools / "fragmented_tombstone_iterator_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _iterator(m, cache_ptr=None, second_ptr=None):
    frag_list = m.FragmentList(
        [m.Fragment(b"a", b"z", 0, 1)], [5], [b"a"])
    return m.FragmentedRangeTombstoneIterator(
        frag_list, m.BytewiseComparator(), 10,
        cache_ptr=cache_ptr, second_ptr=second_ptr)


class DestroyRaiseTest(unittest.TestCase):
    def test_dispose_raise_releases_second_retry_safe(self):
        m = _load()
        calls = []
        def boom(sp):
            calls.append("cache")
            raise RuntimeError("dispose boom")
        cache = m.SharedPtr("cache", on_dispose=boom)
        second = m.SharedPtr(
            "second", on_dispose=lambda sp: calls.append("second"))
        it = _iterator(m, cache, second)
        with self.assertRaises(RuntimeError):
            it.destroy()
        self.assertEqual(calls, ["cache", "second"])
        self.assertTrue(it.destroyed)
        self.assertEqual((second.use, second.weak), (0, 0))
        trace = it.destroy()
        self.assertFalse(any("decrement" in e for e in trace))
        self.assertEqual((cache.use, cache.weak), (0, 0))
        it.seek_to_first()
        self.assertFalse(it.valid())
        shared = m.SharedPtr("shared")
        _iterator(m, shared, shared).destroy()
        self.assertEqual((shared.use, shared.weak), (0, 0))

    def test_destroy_normal_releases_both(self):
        m = _load()
        cache = m.SharedPtr("cache")
        second = m.SharedPtr("second")
        it = _iterator(m, cache, second)
        it.seek_to_first()
        self.assertTrue(it.valid())
        trace = it.destroy()
        self.assertIn("dispose('cache')", trace)
        self.assertIn("dispose('second')", trace)
        self.assertEqual((cache.use, cache.weak), (0, 0))
        self.assertEqual((second.use, second.weak), (0, 0))
        self.assertTrue(it.destroyed)


if __name__ == "__main__":
    unittest.main()
