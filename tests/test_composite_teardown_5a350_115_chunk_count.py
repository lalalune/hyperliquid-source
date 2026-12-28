import importlib.util, pathlib, unittest
TOOL = "composite_teardown_5a350_115"
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

def _holder(chunk_count):
    return m.Holder(
        chunk_ptr=0x9000, chunk_count=chunk_count,
        rec_a_begin=0x3000, rec_a_end=0x3000,
        chunk_begin=0x1000, chunk_end=0x1010,
        rec_c_begin=0x4000, rec_c_end=0x4000,
        chunk_ptrs=[0x1000, 0x2000, 0x5000],
        chunks={0x2000: [m.Record() for _ in range(8)]},
        records={})

class T(unittest.TestCase):
    def test_chunk_count_below_slot_range_refused(self):
        for count in (0, 1, 2):
            with self.assertRaises(ValueError):
                m.destruct(_holder(count))

    def test_exact_chunk_count_still_tears_down(self):
        trace = m.destruct(_holder(3))
        self.assertEqual(trace[-1][0], "free_chunk_array_tail")
        self.assertEqual(trace[-1][3], 24)

if __name__ == "__main__":
    unittest.main()
