import importlib.util, os, pathlib, unittest
TOOL = "optiontypeinfo_maps_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
def _stub(name, **attrs):
    mod = types.ModuleType(name)
    for k, v in attrs.items(): setattr(mod, k, v)
    sys.modules[name] = mod
class _PE(Exception): pass
_stub('enum_registries_115', parse=lambda *a, **k: None, serialize=lambda *a, **k: None)
_stub('find_family_merge_115', ParseError=_PE, bool_parse=lambda v: 0, stoi_parse=lambda v: 0, i32_via_stoll_parse=lambda v: 0, stoll_parse=lambda v: 0, u32_parse=lambda v: 0, u8_parse=lambda v: 0, stoull_parse=lambda v: 0, stoull_alias_parse=lambda v: 0, stod_parse=lambda v: 0.0)
_stub('serializer_115', serialize=lambda k, v: (None, str(v)), escape_copy=lambda b: b)
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        opts = {"mutable": {}, "dboptions": {0x40: True}}
        with self.assertRaises(ValueError):
            m.serialize(opts, "info_log_level")
    def test_control(self):
        opts = {"mutable": {}, "dboptions": {0x40: 1}}
        self.assertEqual(m.serialize(opts, "info_log_level"), "INFO_LEVEL")

if __name__ == "__main__":
    unittest.main()
