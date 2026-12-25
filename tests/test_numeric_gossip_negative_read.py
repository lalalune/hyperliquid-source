import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))

import gossip_response_record
import numeric_selector_static

SECS = [{"type": 1, "address": 0x1000, "size": 1024, "offset": 0}]


class NegativeReadTest(unittest.TestCase):
    def test_gossip_negative_refused(self):
        with self.assertRaises(ValueError):
            gossip_response_record.read(b"x" * 1024, SECS, 0x1000, -1)
        with self.assertRaises(ValueError):
            gossip_response_record.read(b"x" * 1024, SECS, -1, 1)

    def test_numeric_negative_refused(self):
        original = numeric_selector_static.sections
        numeric_selector_static.sections = lambda data: SECS
        try:
            _, read = numeric_selector_static.reader(b"x" * 1024)
        finally:
            numeric_selector_static.sections = original
        with self.assertRaises(ValueError):
            read(0x1000, -1)
        with self.assertRaises(ValueError):
            read(-1, 1)


if __name__ == "__main__":
    unittest.main()
