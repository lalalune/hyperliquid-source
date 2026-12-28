import importlib.util, os, pathlib, unittest
TOOL = "logger_vtable_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_mutating_slot_table_does_not_rewrite_vtable(self):
        orig = m.ENVLOGGER_SLOTS[0]
        try:
            m.ENVLOGGER_SLOTS[0] = (0, "foreign slot")
            self.assertEqual(m.slot_name(m.ENVLOGGER_VTABLE, 0), "~EnvLogger (D1)")
            self.assertEqual(m.slot_fn(m.ENVLOGGER_VTABLE, 0), 0x5FCFB90)
        finally:
            m.ENVLOGGER_SLOTS[0] = orig
    def test_well_formed_control(self):
        self.assertEqual(m.slot_name(m.AUTOROLL_VTABLE, 2), "Close()")
        self.assertEqual(m.buffer_growth(2, 9), 16)
