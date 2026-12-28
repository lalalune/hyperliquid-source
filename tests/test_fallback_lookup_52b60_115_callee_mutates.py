import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "fallback_lookup_52b60_115", tools / "fallback_lookup_52b60_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CalleeMutationTest(unittest.TestCase):
    def test_callee_cannot_rewrite_fallback_slots(self):
        m = _load()
        obj = {"array_0xd10": ["entry"], "default_0xd08": "default"}
        def callee(query, index):
            obj["array_0xd10"][0] = None
            obj["default_0xd08"] = "evil"
            return None
        self.assertEqual(m.fallback_lookup(obj, "q", 0, callee), "entry")
        obj2 = {"array_0xd10": [None], "default_0xd08": "default"}
        def callee2(query, index):
            obj2["default_0xd08"] = "evil"
            return None
        self.assertEqual(
            m.fallback_lookup(obj2, "q", 0, callee2), "default")

    def test_hit_and_plain_miss_unchanged(self):
        m = _load()
        self.assertEqual(
            m.fallback_lookup(None, "q", 0, lambda q, i: "hit"), "hit")
        obj = {"array_0xd10": [None], "default_0xd08": "default"}
        self.assertEqual(
            m.fallback_lookup(obj, "q", 0, lambda q, i: None), "default")


if __name__ == "__main__":
    unittest.main()
