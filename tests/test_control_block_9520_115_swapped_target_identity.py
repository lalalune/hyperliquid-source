import importlib.util, os, pathlib, unittest
TOOL = "control_block_9520_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_swapped_target_refused(self):
        target = m.Target(0)
        out = [None]
        m.make_control_block(out, target)
        other = m.Target(10)
        out[0].target = other
        with self.assertRaises(ValueError):
            m.reset_control_block(out[0])
        self.assertEqual((target.use_count, other.use_count), (1, 10))
    def test_control(self):
        target = m.Target(0)
        out = [None]
        m.make_control_block(out, target)
        self.assertEqual(m.reset_control_block(out[0]), 0)
        self.assertEqual(target.use_count, 0)
if __name__ == "__main__":
    unittest.main()
