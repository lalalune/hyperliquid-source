import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import table_factory_role9_115 as mod

class Run682(unittest.TestCase):
    def _src(self, entries):
        src = mod.BlockBasedTableFactory()
        src.role_map = mod.RoleMap(entries)
        ctrl = mod.ControlBlock(0x64D3A80)
        src.cache_shared = mod.SharedPtr(0x1234, ctrl)
        return src, ctrl
    def test_copy_addrefs_not_aliases(self):
        src, ctrl = self._src({9: 1})
        dst = mod.copy_factory(src)
        self.assertIsNot(dst.cache_shared, src.cache_shared)
        self.assertEqual(ctrl.use, 2)
        dst.cache_shared.release()
        self.assertEqual(src.cache_shared.ptr, 0x1234)
        self.assertEqual(ctrl.use, 1)
    def test_missing_role_no_addref_control(self):
        src, ctrl = self._src({})
        with self.assertRaises(mod.OutOfRangeError):
            mod.copy_factory(src)
        self.assertEqual(ctrl.use, 1)
if __name__ == "__main__":
    unittest.main()
