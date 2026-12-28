import importlib.util, os, pathlib, sys, types, unittest
TOOL = "l1_hash_input_115"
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
    def test_defect_render_shared_evidence_exponential(self):
        node = {"v": 1}
        for _ in range(18):
            node = {"a": node, "b": node}
        with self.assertRaises(ValueError):
            m.render(node)
    def test_control(self):
        shared = {"v": 1}
        out = m.render({"a": shared, "b": shared})
        self.assertEqual(out.count(b'"v": 1'), 2)
if __name__ == "__main__": unittest.main()
