import sys
import types
import unittest
from pathlib import Path

# Stub the ELF helpers: the scan helpers under test are pure.
sys.modules.setdefault(
    "elf_index",
    types.SimpleNamespace(sections=lambda data: []))
sys.modules.setdefault(
    "fde_extents",
    types.SimpleNamespace(fde_extents=lambda data: (None, [], None)))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import tokio_waker_table as m

BLOB = b"\xe8\x01\x00\x00\x00\xff\x15\x02\x00\x00\x00"


class _I(int):
    pass


class CallScanOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for blob, start in ((BLOB, True), (BLOB, _I(0x1000)),
                            (BLOB, -1), (BLOB, "4096"),
                            ("x", 0x1000), (bytearray(BLOB), 0x1000)):
            with self.assertRaises(ValueError, msg=repr((blob, start))):
                m.call_targets(blob, start)
            with self.assertRaises(ValueError, msg=repr((blob, start))):
                m.got_calls(blob, start)
        for blob, pattern in (("abc", b"b"), (b"abc", "b"),
                              (bytearray(b"abc"), b"b"),
                              (b"abc", bytearray(b"b"))):
            with self.assertRaises(ValueError, msg=repr((blob, pattern))):
                m.has(blob, pattern)

    def test_well_formed_preserved(self):
        self.assertEqual(m.call_targets(BLOB, 0x1000), [0x1006])
        self.assertEqual(m.got_calls(BLOB, 0x1000), [0x100D])
        self.assertEqual(m.call_targets(b"\x90", 0), [])
        self.assertTrue(m.has(b"abc", b"b"))
        self.assertFalse(m.has(b"abc", b"z"))


if __name__ == "__main__":
    unittest.main()
