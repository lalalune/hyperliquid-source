import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_insert_ring_115  # noqa: E402
import book_peer_links_115  # noqa: E402
import const_name_flow_115  # noqa: E402
import order_band_gates_115  # noqa: E402

MODS = (book_insert_ring_115, book_peer_links_115, const_name_flow_115, order_band_gates_115,)


def _reader(raw):
    buf = bytes(raw) + b"\x90" * 16
    return lambda va, n: buf[va - 0x1000:va - 0x1000 + n]


class TestShiftsSlash6AndF6F7Test1(unittest.TestCase):
    def test_f6_f7_slash1_test_alias(self):
        for mod in MODS:
            # F6 C8 0F -> test al, 0x0f (ModRM /1 alias of /0)
            r1 = mod.decode(_reader(b"\xf6\xc8\x0f"), 0x1000)
            self.assertEqual(r1.op, "test", mod.__name__)
            self.assertEqual(r1.b, ("i", 0x0F), mod.__name__)
            # 48 F7 C8 01 00 00 00 -> test rax, 1 (ModRM /1 alias of /0)
            r2 = mod.decode(_reader(b"\x48\xf7\xc8\x01\x00\x00\x00"), 0x1000)
            self.assertEqual(r2.op, "test", mod.__name__)
            self.assertEqual(r2.b, ("i", 1), mod.__name__)

    def test_shifts_slash6_sal_alias(self):
        for mod in MODS:
            # 48 C1 F0 03 -> sal/shl rax, 3 (ModRM /6)
            row = mod.decode(_reader(b"\x48\xc1\xf0\x03"), 0x1000)
            self.assertEqual(row.op, "shl", mod.__name__)


if __name__ == "__main__":
    unittest.main()
