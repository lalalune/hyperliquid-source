import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "stats_write_side_115", tools / "stats_write_side_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DelegateCycleTest(unittest.TestCase):
    def test_cyclic_delegate_refuses(self):
        m = _load()
        a = m.StatisticsImpl(shard_bits=0)
        a.delegate = a
        with self.assertRaises(ValueError):
            a.record_tick(1, 5, cpu=(1, 0))
        b = m.StatisticsImpl(shard_bits=0)
        c = m.StatisticsImpl(shard_bits=0)
        b.delegate = c
        c.delegate = b
        with self.assertRaises(ValueError):
            b.set_ticker(1, 5)

    def test_acyclic_delegate_control(self):
        m = _load()
        b = m.StatisticsImpl(shard_bits=0)
        a = m.StatisticsImpl(shard_bits=0, delegate=b)
        a.record_tick(1, 5, cpu=(1, 0))
        self.assertEqual(a.shards[0].tickers[1], 5)
        self.assertEqual(b.shards[0].tickers[1], 5)


if __name__ == "__main__":
    unittest.main()
