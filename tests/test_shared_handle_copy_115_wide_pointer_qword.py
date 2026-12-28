import importlib.util, os, pathlib, unittest
TOOL = "shared_handle_copy_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect_wide_pointer(self):
        cb = m.ControlBlock(7)
        h = m.Holder((2**64 + 5, cb), None, (9, None))
        with self.assertRaises(TypeError):
            m.copy_active_handle(h)
        self.assertEqual(cb.count, 7)
    def test_control_max_qword_pointer(self):
        cb = m.ControlBlock(7)
        h = m.Holder((2**64 - 1, cb), None, (9, None))
        ptr, out_cb, form = m.copy_active_handle(h)
        self.assertEqual((ptr, form, cb.count), (2**64 - 1, "lock", 8))
if __name__ == "__main__": unittest.main()
