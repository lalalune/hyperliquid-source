import importlib.util, os, pathlib, unittest
TOOL = "spot_user_value_b_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
def _stub(name, **attrs):
    mod = types.ModuleType(name)
    for k, v in attrs.items(): setattr(mod, k, v)
    sys.modules[name] = mod
_stub('artifacts', ROOT=pathlib.Path('/tmp'), check=lambda *a, **k: None, manifest_item=lambda *a, **k: {})
_stub('elf_index', sections=lambda data: [{'type': 1, 'flags': 2, 'address': 0x1000, 'size': 0x100, 'offset': 0}], unwind_index=lambda data: (None, []))
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        data = bytes([0x48, 0x8d, 0xff, 0, 0, 0, 0]) + bytes(0xf9)
        with self.assertRaises(ValueError):
            m.lea(data, 0x1000)
    def test_control(self):
        data = bytes([0x48, 0x8d, 0x05, 0, 0, 0, 0]) + bytes(0xf9)
        self.assertEqual(m.lea(data, 0x1000), 0x1007)

if __name__ == "__main__":
    unittest.main()
