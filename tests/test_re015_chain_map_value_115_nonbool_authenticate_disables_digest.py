import importlib.util, os, pathlib, unittest
TOOL = "re015_chain_map_value_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
def _stub(name, **attrs):
    mod = types.ModuleType(name)
    for k, v in attrs.items(): setattr(mod, k, v)
    sys.modules[name] = mod
_stub('elf_index', sections=lambda *a, **k: [])
_stub('fde_extents', eh_frame_records=lambda *a, **k: (None, []))
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        with self.assertRaisesRegex(ValueError, "exact bool"):
            m.extract(b'x', authenticate=0)
    def test_control(self):
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            m.extract(b'x', authenticate=True)

if __name__ == "__main__":
    unittest.main()
