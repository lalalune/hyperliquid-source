import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "locked_ticker_read_115", tools / "locked_ticker_read_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class NegativeShardTest(unittest.TestCase):
    def test_negative_shard_refuses(self):
        m = _load()
        stats = m.Statistics(shard_bits=1)
        with self.assertRaises(ValueError):
            stats.set_ticker(-1, 3, 10)
        with self.assertRaises(ValueError):
            stats.set_histogram(-1, 3, m.Histogram())
        with self.assertRaises(ValueError):
            stats.set_ticker(2, 3, 10)
        self.assertEqual(stats.ticker_getter(3), 0)

    def test_valid_shard_control(self):
        m = _load()
        stats = m.Statistics(shard_bits=1)
        stats.set_ticker(1, 3, 10)
        self.assertEqual(stats.ticker_getter(3), 10)


if __name__ == "__main__":
    unittest.main()
