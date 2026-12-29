import importlib.util, os, pathlib, unittest
TOOL = "re001_checked_read32_caller_output_115"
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
        import hashlib
        orig = m.TARGET_SHA256
        m.TARGET_SHA256 = hashlib.sha256(b'x').hexdigest()
        try:
            with self.assertRaisesRegex(ValueError, "not the pinned"):
                m.extract(b'x')
        finally:
            m.TARGET_SHA256 = orig
    def test_control(self):
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            m.extract(b'x')

if __name__ == "__main__":
    unittest.main()
