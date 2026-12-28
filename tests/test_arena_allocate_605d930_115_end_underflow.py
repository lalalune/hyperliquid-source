import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "arena_allocate_605d930_115", tools / "arena_allocate_605d930_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class EndUnderflowTest(unittest.TestCase):
    def test_end_below_size_refuses(self):
        m = _load()
        arena = m.Arena(end=0x1000, remaining=0x2000)
        with self.assertRaises(ValueError):
            m.arena_allocate(arena, 0x2000, lambda s, z: None)
        self.assertEqual((arena.end, arena.remaining), (0x1000, 0x2000))

    def test_well_formed_carve_control(self):
        m = _load()
        arena = m.Arena(end=0x3000, remaining=0x2000)
        self.assertEqual(m.arena_allocate(arena, 0x2000, lambda s, z: None), 0x1000)
        self.assertEqual((arena.end, arena.remaining), (0x1000, 0))


if __name__ == "__main__":
    unittest.main()
