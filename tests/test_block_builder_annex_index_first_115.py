"""Restart-index check precedes the key read in the hash annex.

DataBlockHashIndexBuilder::Add (0x612ca80) compares the restart index
with 0xfd at 0x612ca95 and, above it, clears the enabled flag at
0x612ca9e and returns. The key slice is loaded only on the other arm
(0x612cab8/0x612cabc). BlockBuilder::Add (0x612a1b0) subtracts the
8-byte tag from the size with no check (0x612a30e), so a key shorter
than 8 bytes matters only while the index is at most 0xfd.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from block_builder_115 import BlockBuilder  # noqa: E402

FULL_KEY = b"user" + b"\x00" * 8


def filled(restarts, interval=1):
    """A live-annex builder whose next add records at that count."""
    b = BlockBuilder(interval, 0, 0, 1, 0.75)
    for _ in range(restarts):
        b.add(FULL_KEY, b"v")
    return b


class AnnexIndexFirstTest(unittest.TestCase):
    def test_short_key_past_the_index_limit_disables_the_annex(self):
        for key in (b"", b"a", b"abcdefg"):
            with self.subTest(size=len(key)):
                b = filled(254)
                self.assertEqual((len(b.restarts), b.annex.enabled),
                                 (254, 1))
                size, estimate = len(b.buffer), b.estimate
                entries = list(b.annex.entries)
                accumulator = b.annex.accumulator
                b.add(key, b"v2")  # restart index 254
                self.assertEqual(len(b.restarts), 255)
                self.assertEqual(b.annex.enabled, 0)
                self.assertEqual(b.annex.entries, entries)
                self.assertEqual(b.annex.accumulator, accumulator)
                entry = bytes([0, len(key), 2]) + key + b"v2"
                self.assertEqual(bytes(b.buffer.data[size:]), entry)
                self.assertEqual(b.estimate, estimate + 4 + len(entry))
                block = b.finish()
                self.assertEqual(int.from_bytes(block[-4:], "little"), 255)

    def test_short_key_at_the_index_limit_is_still_refused(self):
        b = filled(253)  # the next add records restart index 253
        before = (bytes(b.buffer.data), list(b.restarts), b.estimate,
                  b.counter, b.annex.enabled, len(b.annex.entries))
        with self.assertRaises(ValueError):
            b.add(b"abcdefg", b"v2")
        self.assertEqual(
            (bytes(b.buffer.data), list(b.restarts), b.estimate,
             b.counter, b.annex.enabled, len(b.annex.entries)), before)

    def test_index_without_a_new_restart_is_the_current_one(self):
        # 254 restarts and no restart due: the index stays 253.
        b = filled(254)
        b.restart_interval = 2
        with self.assertRaises(ValueError):
            b.add(b"abcdefg", b"v2")
        self.assertEqual((len(b.restarts), b.annex.enabled), (254, 1))

    def test_full_key_past_the_index_limit_is_unchanged(self):
        b = filled(255)
        self.assertEqual((len(b.restarts), b.annex.enabled), (255, 0))
        self.assertEqual(len(b.annex.entries), 254)


if __name__ == "__main__":
    unittest.main()
