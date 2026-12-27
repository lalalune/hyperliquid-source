import pathlib, sys, types, unittest, struct
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        if name == "ROOT":
            return pathlib.Path("/tmp")
        if name == "TARGET":
            return pathlib.Path("/tmp/x")
        if name == "SHA256":
            return "0" * 64
        if name == "RELATIVE":
            return "x"
        return lambda *a, **k: []
for _n in ("elf_index", "fde_extents", "artifacts", "freeze_snapshot_115"):
    sys.modules.setdefault(_n, _Stub(_n))
import begin_block_key_action_115 as target
class T(unittest.TestCase):
    def test_surrogate_refused(self):
        with self.assertRaises(ValueError):
            target.render({"x": "\ud800"})
        with self.assertRaises(ValueError):
            target.render({"\udfff": 1})
    def test_control(self):
        self.assertIn(b'"x": 1', target.render({"x": 1}))
if __name__ == "__main__":
    unittest.main()
