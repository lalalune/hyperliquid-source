#!/usr/bin/env python3
"""Refused arena_init must leave memory untouched (skiplist_rep_factory_115)."""
import os, sys, unittest
from pathlib import Path
_override = os.environ.get("MODULE_PATH")
if _override:
    sys.path.insert(0, str(Path(_override).parent))
    import importlib.util
    _spec = importlib.util.spec_from_file_location("skiplist_rep_factory_115", _override)
    m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
    import skiplist_rep_factory_115 as m

class T(unittest.TestCase):
    def test_refused_hw_writes_nothing(self):
        mem = m.Memory(); arena = 0x500000
        with self.assertRaises(ValueError):
            m.arena_init(mem, arena, 0x8000, 0, 0, (1 << 30) + 1)
        self.assertEqual(mem.read_qword(arena), 0)
        self.assertEqual(mem.read_qword(arena + 0x40), 0)
        self.assertEqual(mem._bytes, {})
    def test_ok_unchanged(self):
        mem = m.Memory(); arena = 0x500000
        _addr, count, _array = m.arena_init(mem, arena, 0x8000, 0, 0, 4)
        self.assertEqual(count, 8)
        self.assertEqual(mem.read_qword(arena), m.CONCURRENT_ARENA_VTABLE)
        self.assertEqual(mem.read_qword(arena + 0x40), 0x1000)

if __name__ == "__main__":
    unittest.main()
