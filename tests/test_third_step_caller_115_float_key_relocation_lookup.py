import importlib.util, os, pathlib, unittest
TOOL = "third_step_caller_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
def _stub(name, **attrs):
    mod = types.ModuleType(name)
    for k, v in attrs.items(): setattr(mod, k, v)
    sys.modules[name] = mod
_stub('artifacts', ROOT=pathlib.Path('/tmp'), check=lambda *a, **k: None, manifest_item=lambda *a, **k: {})
_stub('fde_extents', fde_extents=lambda *a, **k: (None, []))
_stub('freeze_snapshot_115', direct_calls=lambda *a, **k: [], read_va=lambda data, va, n: data[va:va+n], relative_relocations=lambda *a, **k: {}, rip_target=lambda *a, **k: 0)
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def _data(self):
        import struct
        data = bytearray(64); data[0:3] = b"abc"
        struct.pack_into("<QII", data, 16, 3, 1, 2)
        return bytes(data)
    def test_defect(self):
        with self.assertRaises(ValueError):
            m.location(self._data(), {8.0: 0}, 8)
    def test_control(self):
        self.assertEqual(m.location(self._data(), {8: 0}, 8), (b"abc", 1, 2))
        self.assertIsNone(m.location(self._data(), {}, 8))

if __name__ == "__main__":
    unittest.main()
