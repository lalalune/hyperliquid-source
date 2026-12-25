"""Refusal controls for tools/string_field_refresh_54d10_115.py."""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load():
    spec = importlib.util.spec_from_file_location(
        "string_field_refresh_54d10_115",
        ROOT / "tools" / "string_field_refresh_54d10_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def short(data=b"hi", capacity=None):
    return {"data": data, "heap": False, "capacity": capacity}


def heap(data=b"hi", capacity=10):
    return {"data": data, "heap": True, "capacity": capacity}


class RefusalExactTests(unittest.TestCase):
    def test_malformed_shapes_refuse_with_value_error(self):
        m = load()
        cases = [
            (short(capacity=5), short(), "short value needs no capacity"),
            (short(data=None), short(), "short value needs a buffer"),
            (short(data=b"x" * 16), short(), "short value over 15 bytes"),
            (heap(capacity=1), short(), "size over capacity"),
            (heap(data=None), short(), "copy into null-pointer dest"),
            (heap(data=b"h", capacity=1), short(data=b"hello"),
             "copy overflows heap destination"),
        ]
        for dest, produced, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValueError, message):
                    m.assign_produced(dest, produced)

    def test_exact_move_and_copy_still_work(self):
        m = load()
        self.assertEqual(m.assign_produced(short(), heap()),
                         (heap(), []))
        self.assertEqual(m.assign_produced(heap(), short()),
                         ({"data": b"hi", "heap": True, "capacity": 10}, []))
        self.assertEqual(
            m.refresh_string_field(heap(capacity=7), heap(data=b"yo")),
            ({"data": b"yo", "heap": True, "capacity": 10},
             [("old", 8)]))


if __name__ == "__main__":
    unittest.main()
