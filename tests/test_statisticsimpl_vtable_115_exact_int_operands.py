import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import statisticsimpl_vtable_115 as m


class _I(int):
    def __and__(self, other):
        return 0
    def __or__(self, other):
        return 0
    def __rshift__(self, other):
        return 0



class ExactIntOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for value in (True, _I(5), "5", 5.0, None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.bucket_index(value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.u64_to_f64(value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.ThreadSeed(value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.cpu_shard_pick(value, 0)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.cpu_shard_pick(1, value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.HistogramRecord().record(value)
            record = m.HistogramRecord()
            record.count = value
            with self.assertRaises(ValueError, msg=repr(value)):
                record.merge(m.HistogramRecord())
            with self.assertRaises(ValueError, msg=repr(value)):
                m.Status(code=value).ok()
            with self.assertRaises(ValueError, msg=repr(value)):
                m.StatisticsImpl(shard_bits=0, enabled=value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.StatisticsImpl(shard_bits=value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.StatisticsImpl.hist_id_valid(value)
            impl = m.StatisticsImpl(shard_bits=0)
            with self.assertRaises(ValueError, msg=repr(value)):
                impl.set_stats_level(value)
            with self.assertRaises(ValueError, msg=repr(value)):
                impl.record_tick(value, 1, cpu=(1, 0))
            with self.assertRaises(ValueError, msg=repr(value)):
                impl.record_tick(0, value, cpu=(1, 0))

    def test_well_formed_preserved(self):
        self.assertEqual(m.cpu_shard_pick(0, 0xAB000000), -1)
        self.assertEqual(m.cpu_shard_pick(0x100000001, 0xAB000000), 0xAB)
        self.assertTrue(m.Status(code=0x100).ok())
        self.assertTrue(m.StatisticsImpl.hist_id_valid(0x100000033))
        record = m.HistogramRecord()
        record.record((1 << 64) + 5)
        self.assertEqual((record.count, record.total, record.maximum),
                         (1, 5, 5))
        impl = m.StatisticsImpl(shard_bits=0, enabled=0x103)
        self.assertEqual(impl.get_stats_level(), 3)
        impl.record_tick(0x100000000, (1 << 64) + 7, cpu=(1, 0))
        self.assertEqual(impl.get_ticker_count(0), 7)


if __name__ == "__main__":
    unittest.main()
