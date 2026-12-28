import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "element_prepare_115", tools / "element_prepare_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ZeroedMarkDeletedTest(unittest.TestCase):
    def _run(self, m, prepare):
        holder = {"counter": 0, "ready": 0}
        element = {}
        collection = {"field_0x00": 1, "first": [element], "second": []}
        log = m.element_prepare(holder, collection, prepare)
        return holder, element, log

    def test_prepare_deleting_mark_refuses(self):
        m = _load()
        for prepare in (lambda e: e.pop("zeroed_0xa88"),
                        lambda e: e.update(zeroed_0xa88=False)):
            with self.subTest(prepare=prepare):
                with self.assertRaises(ValueError):
                    self._run(m, prepare)

    def test_noop_prepare_control(self):
        m = _load()
        holder, element, log = self._run(m, lambda e: None)
        self.assertEqual(element["zeroed_0xa88"], True)
        self.assertEqual((holder["counter"], holder["ready"]), (1, 1))
        self.assertEqual(log, [("acquire", 9), ("release",)])


if __name__ == "__main__":
    unittest.main()
