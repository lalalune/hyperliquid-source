import importlib.util
import pathlib
import unittest


def _load():
    path = (pathlib.Path(__file__).resolve().parents[1]
            / "tools" / "stats_ticker_map_115.py")
    spec = importlib.util.spec_from_file_location("stats_ticker_map_115", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ShardAliasTest(unittest.TestCase):
    def test_same_shard_twice_refuses(self):
        m = _load()
        shard = {7: 10}
        with self.assertRaises(ValueError):
            m.ticker_sum([shard, shard], 1, 7)

    def test_distinct_shards_control(self):
        m = _load()
        self.assertEqual(
            m.ticker_sum([{7: 10}, {7: 3}], 1, 7), 13)
        # A repeated record past the summed range is unread.
        shard = {7: 10}
        self.assertEqual(m.ticker_sum([shard, shard], 0, 7), 10)


if __name__ == "__main__":
    unittest.main()
