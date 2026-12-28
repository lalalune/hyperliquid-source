import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "record_insert_115", tools / "record_insert_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _owner(m, width):
    owner = m.fresh_owner(width=width)
    owner["products"][0xA50] = {
        "slot0": None,
        "inner_slot2": lambda size: bytearray(size),
        "slots": {0x10: "canonical", 0x08: lambda buf: None},
    }
    return owner


class ResolveWidthTest(unittest.TestCase):
    def test_unsupported_width_refused_before_commit(self):
        m = _load()
        owner = _owner(m, 3)
        out = bytearray(b"\xaa" * 16)
        with self.assertRaises(ValueError):
            m.record_insert(owner, out, (b"key", 3), (b"val", 3),
                            7, 1, direct=0xAABBCC)
        self.assertEqual((owner["a70"], owner["a68"]), (0, 0))
        self.assertEqual(out, bytearray(b"\xaa" * 16))
        with self.assertRaises(ValueError):
            m.resolve_value(1, (b"a", 1), (b"b", 1), 0, 1, 3, None)

    def test_supported_width_still_inserts(self):
        m = _load()
        owner = _owner(m, 4)
        out = bytearray(16)
        status, message, _ = m.record_insert(
            owner, out, (b"key", 3), (b"val", 3), 7, 1,
            direct=0xAABBCCDD)
        self.assertEqual((status, message), ("ok", None))
        self.assertEqual(owner["a70"], 1)
        self.assertEqual(
            m.resolve_value(0xAABBCCDD, (b"a", 1), (b"b", 1),
                            0, 1, 4, None),
            b"\xdd\xcc\xbb\xaa")


if __name__ == "__main__":
    unittest.main()
