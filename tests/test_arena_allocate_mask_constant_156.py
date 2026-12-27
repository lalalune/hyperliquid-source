import importlib, importlib.util, os, sys, unittest
from pathlib import Path
def load(name):
    root = Path(__file__).resolve().parents[1]
    tools = root/'tools' if (root/'tools').is_dir() else root/'green'/'tools'
    sys.path.insert(0, str(tools))
    override = os.environ.get('MODULE_PATH')
    if override:
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
        spec.loader.exec_module(mod); return mod
    return importlib.import_module(name)

m = load('arena_allocate_605d930_115')
class T(unittest.TestCase):
    def test_rebound_mask_refused(self):
        arena = m.Arena(end=100, remaining=50)
        saved = m.MASK64
        try:
            m.MASK64 = 0
            with self.assertRaises(ValueError):
                m.arena_allocate(arena, 10, lambda size, zero: -1)
        finally:
            m.MASK64 = saved
        self.assertEqual((arena.end, arena.remaining), (100, 50))
    def test_ordinary_carve_still_shrinks_from_end(self):
        arena = m.Arena(end=100, remaining=50)
        self.assertEqual(m.arena_allocate(arena, 10, None), 90)
        self.assertEqual((arena.end, arena.remaining), (90, 40))
if __name__ == '__main__': unittest.main()
