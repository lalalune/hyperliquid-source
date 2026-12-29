import importlib.util, os, pathlib, unittest
TOOL = "statistics_impl_ctor_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_shard_stride_shrinks_shards(self):
        orig = m.SHARD_STRIDE
        m.SHARD_STRIDE = 1
        try:
            self.assertEqual(m.alloc_size(2), 2 * 0xCE40 + 0x40)
            addrs = m.shard_record_addresses(0x1000, 2)
            self.assertEqual(addrs[53], 0x1000 + 0xCE40 + 0x598)
        finally:
            m.SHARD_STRIDE = orig
    def test_well_formed_control(self):
        self.assertEqual(m.alloc_size(1), 0xCE40 + 0x40)
        self.assertEqual(m.bucket_count(8), 8)
        self.assertEqual(len(m.shard_record_addresses(0x1000, 1)), 53)
