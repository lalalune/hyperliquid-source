import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


class FakeImage:
    """One mapped section [0x1000, 0x1008) at file offset 16."""

    def __init__(self):
        self.blob = bytes(range(256))
        self.mapped = [{"address": 0x1000, "size": 8, "offset": 16,
                        "type": 1, "name": ".rodata"}]

    def offset(self, va):
        for section in self.mapped:
            if section["address"] <= va < section["address"] + section["size"]:
                return va - section["address"] + section["offset"]
        raise x86_115.EvidenceError("address outside file-backed sections")


class MemoryImageBoundsTests(unittest.TestCase):
    def setUp(self):
        self.memory = x86_115.Memory(FakeImage())

    def test_read_inside_section(self):
        self.assertEqual(self.memory.bytes_at(0x1000, 8),
                         bytes(range(16, 24)))
        # A read ending exactly at the section end is inside.
        self.assertEqual(self.memory.bytes_at(0x1006, 2), bytes([22, 23]))

    def test_read_straddling_section_end_refused(self):
        # Only two bytes of this read lie in the section; the rest
        # must not be silently filled with the following file bytes.
        with self.assertRaises(x86_115.Halt):
            self.memory.bytes_at(0x1006, 8)
        with self.assertRaises(x86_115.Halt):
            self.memory.read(0x1007, 8)

    def test_read_outside_every_section_refused(self):
        with self.assertRaises(x86_115.Halt):
            self.memory.bytes_at(0x1008, 1)
        with self.assertRaises(x86_115.Halt):
            self.memory.bytes_at(0x2000, 4)

    def test_heap_read_unaffected(self):
        self.memory.put_bytes(x86_115.HEAP_BASE, b"\x01\x02\x03\x04")
        self.assertEqual(self.memory.bytes_at(x86_115.HEAP_BASE, 4),
                         b"\x01\x02\x03\x04")


if __name__ == "__main__":
    unittest.main()
