import importlib.util, os, pathlib, unittest
TOOL = "daycount115_static"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
for _name, _attrs in [("evm_amount_scale", {"Image": object}),
                      ("fde_extents", {"eh_frame_records": lambda data: (None, [])})]:
    _mod = types.ModuleType(_name)
    for _k, _v in _attrs.items():
        setattr(_mod, _k, _v)
    sys.modules.setdefault(_name, _mod)
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_require_helper(self):
        orig = m.require
        m.require = lambda ok, message: None
        try:
            with self.assertRaises(ValueError):
                m.days_from_civil(2023, 2, 29)
            with self.assertRaises(ValueError):
                m.days_from_civil(True, 1, 1)
        finally:
            m.require = orig

    def test_well_formed_control(self):
        self.assertEqual(m.days_from_civil(1970, 1, 1), 0)
        self.assertEqual(m.days_from_civil(2024, 2, 29), 19782)
        with self.assertRaises(ValueError):
            m.days_from_civil(2023, 2, 29)
