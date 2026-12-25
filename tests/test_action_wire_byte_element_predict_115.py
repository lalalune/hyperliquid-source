"""RE-005-i3912-byte-element-4e11020 compare.predict: a switch table ending .rodata."""
import importlib.util
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / "research/work-items/RE-005-i3912-byte-element-4e11020"
spec = importlib.util.spec_from_file_location("byte_element_compare", P / "compare.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class FakeNode:
    """A .rodata holding exactly one 92-cell switch table, optionally with 4 spare bytes."""

    def __init__(self, spare=0):
        self.arms = [8 * i for i in range(m.ARMS)]
        self.table_bytes = b"".join(struct.pack("<i", m.START + arm - 0x1000) for arm in self.arms)
        self.data = self.table_bytes + bytes(spare)
        self.im = type("Im", (), {"secs": {".rodata": {"address": 0x1000, "size": len(self.data), "offset": 0}}})()

    def read(self, va, size):
        return self.data[va - 0x1000:va - 0x1000 + size]

    def section(self, va):
        return ".rodata" if 0x1000 <= va < 0x1000 + len(self.data) else None

    def table(self, va, function):
        return [va + cell - function for cell, in struct.iter_unpack("<i", self.read(va, 4 * m.ARMS))]


class PredictArms(unittest.TestCase):
    def test_table_ending_rodata_is_found(self):
        node = FakeNode()
        self.assertEqual(m.predict(node, {"arms": node.arms}), [0x1000])

    def test_table_before_the_end_is_still_found(self):
        node = FakeNode(spare=4)
        self.assertEqual(m.predict(node, {"arms": node.arms}), [0x1000])


if __name__ == "__main__":
    unittest.main()
