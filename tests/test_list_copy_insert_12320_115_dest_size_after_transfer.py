import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "list_copy_insert_12320_115", tools / "list_copy_insert_12320_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run(m, bad):
    mem = {}
    def put(a, v):
        for i in range(8):
            mem[a + i] = (v >> (8 * i)) & 255
    put(0x1000, 0x2000); put(0x1010, 111); put(0x3010, 5)
    if bad:
        mem[0x3010] = 256
    ev = []
    allocs = iter([0x4000])
    try:
        m.list_copy_insert(
            mem, lambda s: next(allocs), lambda a, s: ev.append(("free", a)),
            lambda n, p: ev.append(("hook", n)),
            lambda p, f, l: ev.append(("transfer", p, f, l)),
            0x3000, 0x3000, 0x1000, 0x2000)
    except Exception as exc:
        return ev, mem, exc
    return ev, mem, None


class DestSizeAfterTransferTest(unittest.TestCase):
    def test_malformed_dest_size_refuses_before_transfer(self):
        m = _load()
        ev, mem, exc = _run(m, True)
        self.assertIsNotNone(exc)
        self.assertFalse(any(e[0] == "transfer" for e in ev), ev)

    def test_valid_dest_size_control(self):
        m = _load()
        ev, mem, exc = _run(m, False)
        self.assertIsNone(exc)
        self.assertTrue(any(e[0] == "transfer" for e in ev), ev)
        self.assertEqual(mem[0x3010], 6)


if __name__ == "__main__":
    unittest.main()
