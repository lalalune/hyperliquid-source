import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "distinct_sum_getter_115", tools / "distinct_sum_getter_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _outer(chain):
    return {"field788": {"field28": {"chain": chain}}}


class OutAliasesChainTest(unittest.TestCase):
    def test_out_is_chain_refuses(self):
        m = _load()
        chain = [{"count": 1, "groups": [[(1, 10)]]}]
        with self.assertRaises(ValueError):
            m.distinct_sum_getter(_outer(chain), chain)
        self.assertEqual(chain[0]["count"], 1)

    def test_separate_out_control(self):
        m = _load()
        chain = [{"count": 1, "groups": [[(1, 10)]]}]
        out = [0]
        self.assertEqual(m.distinct_sum_getter(_outer(chain), out), 1)
        self.assertEqual(out, [10])


if __name__ == "__main__":
    unittest.main()
