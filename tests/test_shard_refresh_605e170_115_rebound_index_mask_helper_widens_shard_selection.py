import importlib.util, os, pathlib, unittest
TOOL = "shard_refresh_605e170_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_index_mask_widens_shard_selection(self):
        # Shift 2 selects among 4 shards, so selector 7 indexes
        # shard 3; rebinding the module-level index_mask helper
        # to an all-ones mask must not select shard 7 instead.
        original = m.index_mask
        m.index_mask = lambda shift: 0xFFFFFFFF
        try:
            entry, tls_value, seed_after = m.refresh(
                0x1000, 2, 7, 1)
            self.assertEqual(entry, 0x1000 + 3 * 64)
            self.assertEqual(tls_value, 7)
            self.assertEqual(seed_after, 1)
        finally:
            m.index_mask = original
    def test_well_formed_control(self):
        self.assertEqual(m.refresh(0x1000, 2, 7, 1),
                         (0x1000 + 3 * 64, 7, 1))
        self.assertEqual(m.refresh(0x1000, 2, -1, 1),
                         (0x1000 + 3 * 64, 7, 16807))
        self.assertEqual(m.index_mask(2), 3)
        self.assertEqual(m.park_miller_step(1), 16807)
