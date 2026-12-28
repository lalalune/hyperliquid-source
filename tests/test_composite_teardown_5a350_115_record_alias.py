import importlib.util
import pathlib
import unittest


def _load():
    path = (pathlib.Path(__file__).resolve().parents[1]
            / "tools" / "composite_teardown_5a350_115.py")
    spec = importlib.util.spec_from_file_location("composite_teardown_5a350_115", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class RecordAliasTest(unittest.TestCase):
    def _holder(self, m, records):
        return m.Holder(
            chunk_ptr=0x1000, chunk_count=1,
            rec_a_begin=0x2000, rec_a_end=0x2080,
            chunk_begin=0x3000, chunk_end=0x3000,
            rec_c_end=0x2080, rec_c_begin=0x2000,
            chunk_ptrs=[0x4000], chunks={}, records=records)

    def test_shared_buffer_refuses(self):
        m = _load()
        record = m.Record(nodes=["n1"], buf_begin=0x9000,
                          buf_count=2)
        other = m.Record(nodes=["n2"], buf_begin=0x9000,
                         buf_count=2)
        for records in ({0x2000: record, 0x2040: record},
                        {0x2000: record, 0x2040: other}):
            with self.subTest(records=list(records.values())):
                with self.assertRaises(ValueError):
                    m.destruct(self._holder(m, records))

    def test_distinct_buffers_control(self):
        m = _load()
        trace = m.destruct(self._holder(m, {
            0x2000: m.Record(nodes=["n1"], buf_begin=0x9000,
                             buf_count=2),
            0x2040: m.Record(nodes=["n2"], buf_begin=0x9100,
                             buf_count=1)}))
        frees = [e for e in trace if e[0] == "free_buffer"]
        self.assertEqual([e[2] for e in frees], [0x9000, 0x9100])


if __name__ == "__main__":
    unittest.main()
