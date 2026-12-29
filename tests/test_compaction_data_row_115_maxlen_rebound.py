import importlib.util, pathlib, unittest
TOOL = "compaction_data_row_115"
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)


class T(unittest.TestCase):
    def test_rebound_maxlen_still_renders_full_row(self):
        metrics = {k: 1.0 for k in range(1, 22)}
        metrics[3] = 1024.0
        old = m.MAXLEN; m.MAXLEN = 10
        try:
            out = m.format_row_bytes("L0", metrics)
            with self.assertRaises(ValueError):
                m.format_double(1.5, 2001, 2)
        finally:
            m.MAXLEN = old
        self.assertEqual(len(out), 192)
        self.assertTrue(out.endswith(b"\n"))

    def test_ordinary_render_unchanged(self):
        metrics = {k: 1.0 for k in range(1, 22)}
        metrics[3] = 1024.0
        out = m.format_row_bytes("L0", metrics)
        self.assertEqual(len(out), 192)
        self.assertEqual(m.format_double(1.5, 8, 2), "    1.50")


if __name__ == "__main__":
    unittest.main()
