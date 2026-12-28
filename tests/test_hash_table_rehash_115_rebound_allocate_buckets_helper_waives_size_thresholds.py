import importlib.util, os, pathlib, unittest
TOOL = "hash_table_rehash_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_allocate_buckets_waives_size_thresholds(self):
        # A count of 2**61 raises BadArrayNewLength and the
        # landing pad restores field_0x28 from the caller's
        # snapshot; rebinding the module-level _allocate_buckets
        # helper must not waive that threshold or install a
        # one-slot array under the huge count.
        table = m.Table([None], 1, None, embedded=True,
                        field_0x28="old")
        original = m._allocate_buckets
        m._allocate_buckets = lambda count: [None]
        try:
            with self.assertRaises(m.BadArrayNewLength):
                m.rehash(table, 1 << 61, saved_field_0x28="saved")
            self.assertEqual(table.field_0x28, "saved")
            self.assertEqual(table.bucket_count, 1)
            self.assertEqual(len(table.buckets), 1)
        finally:
            m._allocate_buckets = original
    def test_well_formed_control(self):
        head = m.Node(5, m.Node(6))
        table = m.Table([None, None], 2, head)
        result = m.rehash(table, 4)
        self.assertEqual(result, {"freed_old_array": True,
                                  "bucket_count": 4,
                                  "embedded": False})
        self.assertEqual(table.head.hash_code, 6)
        self.assertEqual(table.head.next.hash_code, 5)
        table = m.Table([None], 1, None, embedded=True,
                        field_0x28="old")
        with self.assertRaises(m.BadArrayNewLength):
            m.rehash(table, 1 << 61, saved_field_0x28="saved")
        self.assertEqual(table.field_0x28, "saved")
