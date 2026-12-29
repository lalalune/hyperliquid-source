import importlib.util, os, pathlib, unittest
TOOL = "block_builder_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_add_after_seal_refused(self):
        b = m.BlockBuilder(16, True, False, 0, 0.5)
        b.add(b"k" * 8, b"v")
        sealed = b.finish()
        with self.assertRaises(ValueError):
            b.add(b"z" * 8, b"v2")
        self.assertEqual(bytes(b.buffer.data), sealed)
    def test_control(self):
        b = m.BlockBuilder(16, True, False, 0, 0.5)
        b.add(b"k" * 8, b"v")
        self.assertTrue(b.finish())
        b.reset()
        b.add(b"z" * 8, b"v2")
        self.assertTrue(b.finish())
if __name__ == "__main__":
    unittest.main()
