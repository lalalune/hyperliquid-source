"""Regression: _hash_bytes tail must match libstdc++ MurmurHash64A.

Expected values are the sibling registry_create_115.hash_bytes results
(verified there against system libstdc++) at seed 0xc70f6907.
"""
import importlib.util
import pathlib
import unittest

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "statisticsimpl_vtable_115", HERE / "statisticsimpl_vtable_115.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class MurmurTailTest(unittest.TestCase):
    def test_tail_lengths(self):
        cases = {
            b"": 0x553E93901E462A6E,
            b"a": 0x454DDEE488C1ED6B,
            b"abc": 0x32D82BF8ED3DBA39,
            b"1234567": 0x6D7A4E79E8A2CBF6,
            b"12345678": 0x8C5B90A33A04DCA5,
            b"123456789": 0xAAEB28D3D5F165C0,
            b"hello world": 0x4D6686D362067FF9,
        }
        for data, expected in cases.items():
            self.assertEqual(mod._hash_bytes(data, 0xC70F6907), expected, data)


if __name__ == "__main__":
    unittest.main()
