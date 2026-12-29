import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "element_reset_115", tools / "element_reset_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _obj(m, tok80, tokc8):
    empty = {"elements": [], "live": 0}
    return {
        "dword_0x00": 1, "buf_0x08": bytearray(b"x"), "qword_0x10": 1,
        "buf_0x28": bytearray(b"x"), "qword_0x30": 1,
        "block_0x48": bytearray(0x38),
        "array_0x80": {"elements": [{"field": m.string_field(tok80, 1)}],
                       "live": 1},
        "list_0xa8": {"head": {"id": "N1", "next": None,
                               "callee_arg": "A"}},
        "array_0xc8": {"elements": [{
            "f_0x100": m.string_field(tokc8, 1),
            "f_0xe0": m.string_field(None, 0),
            "f_0x50": m.string_field(None, 0),
            "f_0x30": m.string_field(None, 0)}], "live": 1},
        "array_0xe0": dict(empty),
        "field_0xf8": 0, "field_0x110": 0,
        "buf_0x138": bytearray(b"x"), "buf_0x160": bytearray(b"x")}


class SameHeapTokenTest(unittest.TestCase):
    def test_same_token_in_two_fields_refuses(self):
        m = _load()
        obj = _obj(m, "TOK", "TOK")
        with self.assertRaises(ValueError):
            m.element_reset(obj, lambda arg: None)
        self.assertEqual(obj["dword_0x00"], 1)

    def test_distinct_tokens_control(self):
        m = _load()
        result = m.element_reset(_obj(m, "TOK1", "TOK2"),
                                 lambda arg: None)
        self.assertEqual(result["deletes"],
                         [("TOK1", 2), ("N1", 0x30), ("TOK2", 2)])


if __name__ == "__main__":
    unittest.main()
