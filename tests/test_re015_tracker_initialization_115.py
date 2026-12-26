import sys, types, unittest
from pathlib import Path
_tools = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(_tools))
try:
    import elf_index, fde_extents  # noqa: F401
except ImportError:
    for _n in ("elf_index", "fde_extents"):
        sys.modules.setdefault(_n, types.ModuleType(_n))
    sys.modules["elf_index"].sections = lambda data: []
    sys.modules["elf_index"].unwind_index = lambda data: (None, [])
    sys.modules["fde_extents"].eh_frame_records = lambda data, secs: (None, [])
    sys.modules["fde_extents"].uleb = lambda data, pos, limit: (0, pos)

import importlib.util
from pathlib import Path
_p = Path(__file__).resolve().parents[1] / "tools" / "re015_tracker_initialization_115.py"
_s = importlib.util.spec_from_file_location("re015_tracker_initialization_115", _p)
m = importlib.util.module_from_spec(_s); _s.loader.exec_module(m)


TEXT = {"name": ".text", "type": 1, "address": 0x1000, "offset": 0x100, "size": 0x100, "flags": 6}
NULL = {"name": "", "type": 0, "address": 0x1000, "offset": 0x999, "size": 0x100, "flags": 0}
NOBITS = {"name": ".bss", "type": 8, "address": 0x1000, "offset": 0x999, "size": 0x100, "flags": 3}

class LocateSectionType(unittest.TestCase):
    def test_null_section_does_not_shadow_text(self):
        sec, off = m.locate([TEXT, NULL], 0x1000, 16)
        self.assertEqual((sec["name"], off), (".text", 0x100))

    def test_null_only_is_not_file_backed(self):
        with self.assertRaises(ValueError):
            m.locate([NULL], 0x1000, 16)

    def test_nobits_still_excluded_and_text_ok(self):
        sec, off = m.locate([NOBITS, TEXT], 0x1010, 16)
        self.assertEqual((sec["name"], off), (".text", 0x110))

if __name__ == "__main__":
    unittest.main()
