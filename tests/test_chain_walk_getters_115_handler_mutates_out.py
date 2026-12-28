import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "chain_walk_getters_115", tools / "chain_walk_getters_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _outer(handler):
    return {"member788": {"head6b0": {
        "slot_id": 123, "handler": handler, "next": None}}}


class HandlerMutatesOutTest(unittest.TestCase):
    def test_mutating_raising_handler_restores_out(self):
        m = _load()
        out = [42]
        def bad(node):
            out[0] = 99
            raise RuntimeError("boom")
        with self.assertRaises(RuntimeError):
            m.run_getter(_outer(bad), 0x70, out)
        self.assertEqual(out, [42])

    def test_plain_handler_control(self):
        m = _load()
        out = [42]
        self.assertEqual(m.run_getter(_outer(lambda n: 7), 0x70, out), 1)
        self.assertEqual(out, [7])

    def test_write_then_malformed_return_restores_out(self):
        m = _load()
        out = [42]
        def bad(node):
            out[0] = 99
            return True
        with self.assertRaises(ValueError):
            m.run_getter(_outer(bad), 0x70, out)
        self.assertEqual(out, [42])

    def test_resize_then_valid_return_restores_out(self):
        m = _load()
        out = [42]
        def bad(node):
            out.append(99)
            return 7
        with self.assertRaises(ValueError):
            m.run_getter(_outer(bad), 0x70, out)
        self.assertEqual(out, [42])


if __name__ == "__main__":
    unittest.main()
