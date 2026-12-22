import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import node115_retry_state as subject


class RetryStateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = subject.produce()
        cls.body = bytes.fromhex(cls.record['body_hex'])

    def test_exact_target_and_bound_caller(self):
        self.assertEqual(self.record, json.loads((subject.PACKET / 'records.json').read_text()))
        self.assertEqual(len(self.body), 2727)
        self.assertEqual(self.record['native_instructions'], 544)
        self.assertEqual(self.record['caller_context']['exported_instructions'], 8)
        self.assertEqual([x['line'] for x in self.record['source_locations']], [30, 32, 41])
        self.assertFalse(self.record['gates_changed'])

    def mutate(self, pc, original, altered):
        original, altered = bytes.fromhex(original), bytes.fromhex(altered)
        offset = pc - subject.START
        self.assertEqual(self.body[offset:offset + len(original)], original)
        body = self.body[:offset] + altered + self.body[offset + len(original):]
        with self.assertRaisesRegex(ValueError, 'Retry instruction changed'):
            subject.check_body(body)

    def test_attempt_limit_is_unsigned(self):
        self.mutate(0x2a6471c, '0f835cfbffff', '0f8d5cfbffff')

    def test_attempt_increment_is_one(self):
        self.mutate(0x2a64722, '488d4101', '488d4102')

    def test_pending_persists_outer_state_three(self):
        self.mutate(0x2a64a2e, 'b003', 'b001')

    def test_ready_persists_outer_state_one(self):
        self.mutate(0x2a64ac7, 'b001', 'b003')

    def test_wait_helper_pending_branch(self):
        self.mutate(0x2a646aa, '0f8562030000', '0f8462030000')

    def test_retry_tag_two_is_not_ready(self):
        self.mutate(0x2a6488a, '0f85a5010000', '0f84a5010000')

    def test_old_empty_result_skips_deallocation(self):
        self.mutate(0x2a6493e, '740f', '750f')

    def test_operation_descriptor_has_second_half(self):
        self.mutate(0x2a6474d, '0f118be0000000', '0f118bd0000000')

    def test_every_dispatch_table_entry_rejects_corruption(self):
        starts = {i.address for i in subject.check_body(self.body)}
        for row in self.record['dispatch_tables']:
            raw = bytes.fromhex(row['raw_hex'])
            for offset in range(0, len(raw), 4):
                altered = bytearray(raw)
                altered[offset] ^= 1
                with self.subTest(table=hex(row['va']), entry=offset // 4):
                    with self.assertRaisesRegex(ValueError, 'dispatch table changed'):
                        subject.check_table(row['va'], altered, starts)

    def test_wrong_target(self):
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            subject.produce(b'not node115')

    def test_truncated_decode(self):
        with self.assertRaisesRegex(ValueError, 'Incomplete native decode'):
            subject.check_body(self.body[:-1])



class ExactShapeTests(unittest.TestCase):
    def test_dispatch_tables_read_only(self):
        with self.assertRaises(TypeError):
            subject.TABLES[0x603058] = ()
        with self.assertRaises(AttributeError):
            subject.TABLES[0x603058].append(0)

    def test_check_table_rejects_lying_shapes(self):
        va = 0x603058
        raw = b'\x00' * 16
        for bad_va, bad_raw, bad_starts in (
                (True, raw, set()), (va, 'raw', set()),
                (va, raw, []), (0x1234, raw, set())):
            with self.assertRaisesRegex(ValueError, 'dispatch table changed'):
                subject.check_table(bad_va, bad_raw, bad_starts)

    def test_check_table_rejects_truncated_or_oversized_entries(self):
        # 4 entries x i32 = 16 bytes; non-multiple/truncated/oversized raw
        # must raise ValueError, not leak struct.error from iter_unpack.
        for raw in (b'\x00' * 15, b'\x00' * 17, b'\x00' * 18,
                    bytearray(b'\x00' * 12), b'\x00' * 20):
            with self.subTest(length=len(raw)):
                with self.assertRaisesRegex(ValueError, 'dispatch table changed'):
                    subject.check_table(0x603058, raw, set())

    def test_exact_bytes_gates(self):
        with self.assertRaisesRegex(ValueError, 'Incomplete native decode'):
            subject.check_body(bytearray(b'x'))
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            subject.produce(bytearray(b'x'))
        with self.assertRaisesRegex(ValueError, 'exact bytes'):
            subject.canonical_export('x')

if __name__ == '__main__':
    unittest.main()
