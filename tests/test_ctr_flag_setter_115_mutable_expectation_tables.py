import importlib.util, os, pathlib, unittest
TOOL = "ctr_flag_setter_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

import sys, types
_s = types.ModuleType("artifacts")
_s.ROOT = pathlib.Path('/tmp')
_s.check = lambda *a: None
_s.manifest_item = lambda *a: {}
sys.modules["artifacts"] = _s
_s = types.ModuleType("fde_extents")
_s.fde_extents = lambda data: (None, [], None)
sys.modules["fde_extents"] = _s
_s = types.ModuleType("freeze_snapshot_115")
_s.SHA256 = '0'*64
_s.RELATIVE = 'x'
_s.TARGET = pathlib.Path('/tmp/x')
_s.direct_calls = lambda *a: []
_s.fixed = lambda *a: None
_s.frame = lambda *a: 0
_s.read_va = lambda *a: b''
_s.relative_relocations = lambda *a: {}
_s.rip_target = lambda *a: 0
sys.modules["freeze_snapshot_115"] = _s

_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_a_control(self):
        self.assertEqual(m.FIXED[0x5583120], 'b001')
        self.assertTrue(len(m.STRINGS) == 2 and len(m.LOCATIONS) == 2)
    def test_z_mutable_expectations(self):
        for table in (m.FIXED, m.STRINGS, m.LOCATIONS):
            with self.assertRaises((AttributeError, TypeError)):
                table.clear()
if __name__ == "__main__":
    unittest.main()
