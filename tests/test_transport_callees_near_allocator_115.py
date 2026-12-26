"""rebuild/near.py: an allocator entry must stand at the same place with the same name."""
import importlib.util
from pathlib import Path
import sys
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
NEAR = ROOT / 'research/work-items/RE-012-i3911-transport-callees/rebuild/near.py'


def load():
    compare = types.ModuleType('compare')
    compare.placer = types.SimpleNamespace(JEMALLOC={'sdallocx': 0x635de30, 'mallocx': 0x1111})
    compare.uc = None
    sys.modules.setdefault('callees', types.ModuleType('callees'))
    sys.modules['compare'] = compare
    spec = importlib.util.spec_from_file_location('near', NEAR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class AllocatorOk(unittest.TestCase):
    def test_same_entry_same_name(self):
        near = load()
        self.assertTrue(near.allocator_ok('_rjem_sdallocx', '0x635de30'))
        self.assertFalse(near.allocator_ok('_rjem_mallocx', '0x635de30'))
        self.assertFalse(near.allocator_ok('_ZN3std3foo', '0x635de30'))
        self.assertTrue(near.allocator_ok('_ZN3std3foo', '0x2222'))
        self.assertFalse(near.allocator_ok('_rjem_sdallocx', '_Unwind_Resume'))


if __name__ == '__main__':
    unittest.main()
