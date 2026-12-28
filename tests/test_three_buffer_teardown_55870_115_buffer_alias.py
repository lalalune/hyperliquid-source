import importlib.util
import pathlib
import unittest


def _load():
    path = (pathlib.Path(__file__).resolve().parents[1]
            / "tools" / "three_buffer_teardown_55870_115.py")
    spec = importlib.util.spec_from_file_location(
        "three_buffer_teardown_55870_115", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ThreeBufferAliasTest(unittest.TestCase):
    def test_aliased_allocations_refuse(self):
        m = _load()
        # Same begin in two buffers: one allocation sized-deleted
        # twice. Overlapping ranges and an empty begin inside
        # another range free (part of) one allocation twice.
        # ref48 at/inside a buffer is released after that buffer
        # was already freed.
        cases = [
            ((0x1000, 0x1010), (0x1000, 0x1010), (0, 0), 0),
            ((0x1000, 0x1020), (0x1010, 0x1030), (0, 0), 0),
            ((0x1000, 0x1000), (0x1000, 0x1010), (0, 0), 0),
            ((0x1008, 0x1008), (0x1000, 0x1010), (0, 0), 0),
            ((0x1000, 0x1010), (0, 0), (0, 0), 0x1000),
            ((0x1000, 0x1010), (0, 0), (0, 0), 0x1008),
        ]
        for args in cases:
            with self.subTest(args=args):
                with self.assertRaises(ValueError):
                    m.teardown(*args)

    def test_distinct_and_adjacent_control(self):
        m = _load()
        # Distinct buffers, adjacent ranges, an empty buffer at
        # another buffer's end and a distinct ref48 are
        # separate allocations; order and sizes are unchanged.
        self.assertEqual(
            m.teardown((0x1000, 0x1010), (0x1010, 0x1020),
                       (0x1020, 0x1020), 0x1030),
            [("sized_delete", "A", 0x1000, 0x10),
             ("sized_delete", "B", 0x1010, 0x10),
             ("sized_delete", "C", 0x1020, 0),
             ("release", 0x1030)])
        self.assertEqual(
            m.teardown((0, 0), (None, None), (0x2000, 0x2008), 0),
            [("sized_delete", "C", 0x2000, 8)])


if __name__ == "__main__":
    unittest.main()
