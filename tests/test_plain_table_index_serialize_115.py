"""Regression tests for PlainTableIndex.serialize() chain bounds and u32
width semantics in tools/plain_table_index_115.py (0x6198370).

Pinned by research/work-items/RE-001-plain-table-index-115/serializer-6198370.objdump.txt:
- 0x61984ee..0x619853f: multi-entry bucket writes at most counts[i] nodes
  into slots (counts[i] - 1) down to 0, stopping when slot 0 is written
  or node->next is NULL, instead of indexing by len(chain).
- 0x61983b0..0x6198428: bucket_count, total_keys, suffix_size, and total
  allocation size are computed at 32-bit width (`mov %esi,%esi`).
"""

import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import plain_table_index_115 as mod


class TestPlainTableSerializeChainBounds(unittest.TestCase):
    def _make_index(self, bucket_count, total_keys, suffix_size):
        idx = mod.PlainTableIndex([1, 2, 10])
        idx.bucket_count = bucket_count
        idx.total_keys = total_keys
        idx.suffix_size = suffix_size
        return idx

    def test_shorter_chain_places_nodes_at_top_slots(self):
        """When counts[0] == 3 but the linked list only has 2 nodes (A -> B),
        0x6198509..0x619853f writes A at slot 2 (c-1) and B at slot 1 (c-2),
        leaving slot 0 untouched (0)."""
        n1 = mod.Entry(1, 0x11111111)
        n2 = mod.Entry(1, 0x22222222)
        n1.next = n2
        suffix_size = mod.varint_len(3) + 3 * 4
        idx = self._make_index(1, 3, suffix_size)
        out = idx.serialize([n1], [3])
        # Header: varint(1) + varint(3) = 2 bytes; 1 bucket slot = 4 bytes;
        # suffix: varint(3) (1 byte) + 3 * u32 (12 bytes).
        self.assertEqual(len(out), 2 + 4 + 1 + 12)
        slot0 = struct.unpack_from("<I", out, 2)[0]
        self.assertEqual(slot0, mod.MULTI_FLAG | 0)
        self.assertEqual(out[6], 3)
        s0, s1, s2 = struct.unpack_from("<III", out, 7)
        self.assertEqual((s0, s1, s2), (0, 0x22222222, 0x11111111))

    def test_longer_chain_capped_at_bucket_count_without_overwriting_next_bucket(self):
        """When counts[0] == 2 but the linked list has 3 nodes (A -> B -> C),
        0x6198526..0x619853f writes only A at slot 1 and B at slot 0, and
        does not spill C into bucket 1's suffix region."""
        a = mod.Entry(1, 0xAAAAAAAA)
        b = mod.Entry(1, 0xBBBBBBBB)
        c = mod.Entry(1, 0xCCCCCCCC)
        a.next = b
        b.next = c

        d = mod.Entry(2, 0xDDDDDDDD)
        e = mod.Entry(2, 0xEEEEEEEE)
        d.next = e

        suffix_size = (mod.varint_len(2) + 8) * 2
        idx = self._make_index(2, 4, suffix_size)
        out = idx.serialize([a, d], [2, 2])
        # Header: varint(2)+varint(4)=2 bytes; 2 bucket slots=8 bytes; suffix starts at 10.
        self.assertEqual(out[10], 2)
        b0_s0, b0_s1 = struct.unpack_from("<II", out, 11)
        self.assertEqual((b0_s0, b0_s1), (0xBBBBBBBB, 0xAAAAAAAA))
        # Bucket 1 suffix starts at offset 10 + 9 = 19 and must be intact.
        self.assertEqual(out[19], 2)
        b1_s0, b1_s1 = struct.unpack_from("<II", out, 20)
        self.assertEqual((b1_s0, b1_s1), (0xEEEEEEEE, 0xDDDDDDDD))

    def test_null_head_with_multi_count_writes_varint_and_skips_loop(self):
        """0x6198504..0x6198507 skips the chain loop when heads[i] is NULL."""
        suffix_size = mod.varint_len(2) + 8
        idx = self._make_index(1, 2, suffix_size)
        out = idx.serialize([None], [2])
        self.assertEqual(out[6], 2)
        self.assertEqual(struct.unpack_from("<II", out, 7), (0, 0))

    def test_u32_masking_on_header_and_log_fields(self):
        """0x61983a2 / 0x61983b0 / 0x61983d5 / 0x6198558 read bucket_count,
        total_keys, and suffix_size as 32-bit dwords."""
        idx = self._make_index((1 << 32) + 1, (1 << 32) + 2, (1 << 32) + 0)
        out = idx.serialize([None], [0])
        self.assertEqual(len(out), 1 + 1 + 4)
        self.assertEqual(struct.unpack_from("<I", out, 2)[0], mod.EMPTY_BUCKET)
        self.assertIn("Reserving 0 bytes", idx.log_records[0][1])
        self.assertIn("hash table size: 1, suffix_map length 0", idx.log_records[1][1])


if __name__ == "__main__":
    unittest.main()
