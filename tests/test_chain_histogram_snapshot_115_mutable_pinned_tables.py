import importlib.util, os, pathlib, unittest
TOOL = "chain_histogram_snapshot_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect_mutated_boundaries_move_bucket_edges(self):
        saved = m.BOUNDARIES[0]
        try:
            m.BOUNDARIES[0] = 0
            self.assertEqual(m.bucket_index(1), 0)
            hist = m.Histogram(); hist.record(1)
            self.assertEqual(hist.buckets[0], 1)
        finally:
            m.BOUNDARIES[0] = saved
    def test_control(self):
        self.assertEqual(m.bucket_index(1), 0)
        self.assertEqual(m.bucket_index(2), 1)
        hist = m.Histogram(); hist.record(1)
        self.assertEqual((hist.count, hist.min, hist.max), (1, 1, 1))
if __name__ == "__main__": unittest.main()
