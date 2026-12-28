import importlib.util, os, pathlib, unittest
TOOL = "chain_length_getter_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect_rebound_mask64_aliases_wide_head(self):
        saved = m.MASK64
        try:
            m.MASK64 = 0xFF
            with self.assertRaisesRegex(ValueError, "pinned"):
                m.chain_length(0x101, {1: 2, 2: 1})
        finally:
            m.MASK64 = saved
    def test_control(self):
        self.assertEqual(m.chain_length(1, {1: 2, 2: 1}), 1)
        out = [None]
        self.assertEqual(
            m.chain_length_getter({"field788": {"field28": 1}}, out,
                                  {1: 1}), 1)
        self.assertEqual(out, [0])
if __name__ == "__main__": unittest.main()
