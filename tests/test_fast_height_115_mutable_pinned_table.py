import importlib.util, os, pathlib, unittest
TOOL = "fast_height_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
_art = types.ModuleType("artifacts"); _art.ROOT = pathlib.Path("/tmp")
_art.check = lambda binary, identity: None
_art.manifest_item = lambda root, rel: {"sha256": "x"}
_fde = types.ModuleType("fde_extents"); _fde.fde_extents = lambda data: (None, [], None)
_frz = types.ModuleType("freeze_snapshot_115")
_frz.SHA256 = "x"; _frz.direct_calls = lambda data, t: []
_frz.fixed = lambda data, va, expect: None; _frz.frame = lambda fdes, site: 0
_frz.read_va = lambda data, va, n: b""; _frz.relative_relocations = lambda data: {}
_frz.rip_target = lambda data, va, prefix, length: 0
sys.modules.update({"artifacts": _art, "fde_extents": _fde,
                    "freeze_snapshot_115": _frz})
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect_fixed_table_mutable(self):
        with self.assertRaises(TypeError):
            m.FIXED[0x5a6c349] = "00"
        with self.assertRaises((TypeError, AttributeError)):
            m.FIXED.clear()
    def test_control(self):
        self.assertEqual(m.FIXED[0x5a6c349], "4c89f7")
        self.assertIn(b'"a": 1', m.render({"a": 1}))
if __name__ == "__main__": unittest.main()
