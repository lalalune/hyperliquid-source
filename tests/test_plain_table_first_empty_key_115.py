import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import plain_table_index_115 as m

def entries(idx):
    return [(e.hash, e.arg4) if hasattr(e, "hash") else e
            for chunk in idx.store.chunks for e in chunk]

class FirstEmptyKey(unittest.TestCase):
    def test_first_empty_key_is_new(self):
        idx = m.PlainTableIndex([10, 20, 30])
        idx.record_key(b"", 7)
        self.assertEqual(idx.total_keys, 1)
        self.assertEqual(idx.stored_hash, 397)
        self.assertEqual(len(entries(idx)), 1)
    def test_second_empty_key_resamples_real_hash(self):
        idx = m.PlainTableIndex([10, 20, 30])
        idx.record_key(b"", 7)
        idx.record_key(b"", 8)
        self.assertEqual(idx.total_keys, 1)
        self.assertEqual(idx.stored_hash, 397)
    def test_first_nonempty_unchanged(self):
        idx = m.PlainTableIndex([10, 20, 30])
        idx.record_key(b"a", 7)
        self.assertEqual(idx.total_keys, 1)
        self.assertEqual(len(entries(idx)), 1)

if __name__ == "__main__":
    unittest.main()
