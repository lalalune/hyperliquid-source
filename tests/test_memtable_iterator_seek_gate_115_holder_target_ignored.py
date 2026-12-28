import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "memtable_iterator_seek_gate_115", tools / "memtable_iterator_seek_gate_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _levels(m):
    return [(m.KNOWN_FN, True)] * 3 + [(0x1234, False)]


class HolderTargetIgnoredTest(unittest.TestCase):
    def test_malformed_holder_target_refuse(self):
        m = _load()
        for holder28, target_len in (("bad", None), (100, "\ud800")):
            with self.subTest(holder28=holder28, target_len=target_len):
                with self.assertRaises(ValueError):
                    m.seek_gate(1, holder28, target_len, _levels(m), {},
                                0, 0, 0, 0, 0, 0, True)

    def test_wellformed_control(self):
        m = _load()
        self.assertEqual(
            m.seek_gate(1, 100, 108, _levels(m), {}, 0, 0, 0, 0, 0, 0, True),
            ("inner", True, {}, None))


if __name__ == "__main__":
    unittest.main()
