import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "tag13_query_2cf0_115", tools / "tag13_query_2cf0_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class MessageSnapshotTest(unittest.TestCase):
    def test_slot_mutating_ranges_does_not_change_message(self):
        m = _load()
        records = [(b"ab", 2)]
        elements = []

        def slot18():
            records.append((b"xyz", 3))
            elements.append(lambda: 9)
            return 7

        elements.append(slot18)
        message = m.build_message_tag13(records, elements)
        expected = m.build_message_tag13([(b"ab", 2)], [lambda: 7])
        self.assertEqual(message, expected)

    def test_plain_message_control(self):
        m = _load()
        message = m.build_message_tag13(
            [(b"ab", 2), (b"c", 1)], [lambda: 7, lambda: 8])
        self.assertEqual(message[:8], (0x700).to_bytes(8, "little"))
        self.assertEqual(message[8:12], (2).to_bytes(4, "little"))


if __name__ == "__main__":
    unittest.main()
