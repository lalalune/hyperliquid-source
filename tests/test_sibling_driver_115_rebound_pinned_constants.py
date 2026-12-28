import importlib.util, os, pathlib, sys, types, unittest
TOOL = "sibling_driver_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(m)


def _drive(slot):
    outer = {"inner": {}, "counter": 0, "first_flag": 0, "flag": 0}
    collection = {"dispatch_object": {"slot": slot},
                  "lazy": {"inner": None, "cb_arg": None, "flag": 0}}
    calls = []
    result = m.drive(outer, collection, None,
                     lambda *a: None, lambda *a: None,
                     lambda obj: calls.append(obj),
                     lambda *a: None, lambda *a: None)
    return result, calls


class TestSiblingDriver(unittest.TestCase):
    def test_rebound_default_slot_addr_refused(self):
        saved = m.DEFAULT_SLOT_ADDR
        try:
            m.DEFAULT_SLOT_ADDR = 0x1234
            with self.assertRaises(ValueError):
                _drive(0x1234)
        finally:
            m.DEFAULT_SLOT_ADDR = saved

    def test_well_formed_drive_dispatches_foreign_slot(self):
        result, calls = _drive(0x1234)
        self.assertEqual(result, 1)
        self.assertEqual(len(calls), 1)
        result, calls = _drive(m.DEFAULT_SLOT)
        self.assertEqual(result, 1)
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
