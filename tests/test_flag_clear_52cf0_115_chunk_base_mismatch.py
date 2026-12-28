import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "flag_clear_52cf0_115", tools / "flag_clear_52cf0_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _owner(m, chunk_base, cursor):
    entry = m.Entry(1, 1)
    chunk = m.Chunk(chunk_base,
                    [entry] + [m.Entry(9, 1) for _ in range(15)])
    return ({"cursor": cursor, "chunk_end": cursor + 0x20,
             "end": 0x2200, "slots": [0x1000, 0x2200],
             "chunks": {0x1000: chunk}}, entry)


class ChunkBaseMismatchTest(unittest.TestCase):
    def test_mismatched_chunk_base_refuses(self):
        m = _load()
        owner, entry = _owner(m, 0x2000, 0x2000)
        with self.assertRaises(ValueError):
            m.flag_clear(owner, 5, [])
        self.assertEqual(entry.flag, 1)

    def test_matching_chunk_base_control(self):
        m = _load()
        owner, entry = _owner(m, 0x1000, 0x1000)
        events = []
        self.assertEqual(m.flag_clear(owner, 5, events), "returned")
        self.assertEqual(entry.flag, 0)


if __name__ == "__main__":
    unittest.main()
