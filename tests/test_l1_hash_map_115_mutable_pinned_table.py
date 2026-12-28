import importlib.util, os, pathlib, sys, types, unittest
TOOL = "l1_hash_map_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
for _n in ("artifacts", "fde_extents", "freeze_snapshot_115"):
    sys.modules.setdefault(_n, types.ModuleType(_n))
_a = sys.modules["artifacts"]; _a.ROOT = pathlib.Path("/tmp"); _a.check = lambda *x, **k: None; _a.manifest_item = lambda *x, **k: {}
sys.modules["fde_extents"].fde_extents = lambda *x, **k: (None, [], None)
_f = sys.modules["freeze_snapshot_115"]
for _k, _v in dict(RELATIVE="artifacts/node/115/hl-node", SHA256="x", TARGET=pathlib.Path("/tmp/x"), direct_calls=lambda *x, **k: [], fixed=lambda *x, **k: None, frame=lambda *x, **k: 0, read_va=lambda *x, **k: b"", relative_relocations=lambda *x, **k: {}, rip_target=lambda *x, **k: 0).items(): setattr(_f, _k, _v)
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect_fixed_table_mutable(self):
        with self.assertRaises(TypeError):
            m.FIXED[0x5a04708] = "00"
        with self.assertRaises(TypeError):
            del m.FIXED[0x5a04708]
    def test_control(self):
        self.assertEqual(m.FIXED[0x5a04708], "e8a3a13cff")
        self.assertIn(b'"a": 1', m.render({"a": 1}))
if __name__ == "__main__": unittest.main()
