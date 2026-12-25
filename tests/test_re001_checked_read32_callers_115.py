"""Static positive and negative controls for the five #115 reader callers."""
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import re001_checked_read32_callers_115 as subject
from elf_index import sections

PACKET = ROOT / 'research/work-items/RE-001-node115-checked-read32-caller-result/all-direct-callers'


class CheckedRead32Callers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = subject.leaf.TARGET.read_bytes()
        cls.result = subject.collect(cls.data)
        cls.rows = cls.result['direct_calls']
        cls.text = next(s for s in sections(cls.data) if s['name'] == '.text')

    def test_all_direct_calls_bind_to_distinct_fdes(self):
        self.assertEqual([r['site'] for r in self.rows],
                         [0x4e04ea7, 0x4e182ed, 0x5434b3d, 0x5968dd8, 0x5ad0abc])
        self.assertEqual(len({r['fde']['start'] for r in self.rows}), 5)
        self.assertEqual([r['local_output_rsp_offset'] for r in self.rows],
                         [0, 0x28, 0x28, 8, 0x28])

    def test_two_wrappers_match_outside_the_rel32_operand(self):
        a, b = self.rows[1:3]
        def body(row):
            fde = row['fde']
            offset = self.text['offset'] + fde['start'] - self.text['address']
            return self.data[offset:offset + fde['end'] - fde['start']]
        aa, bb = body(a), body(b)
        # The 5-byte direct call starts 13 bytes into both 115-byte bodies.
        self.assertEqual(len(aa), 115)
        self.assertNotEqual(aa, bb)
        self.assertEqual(aa[:14] + aa[18:], bb[:14] + bb[18:])
        self.assertEqual(a['error_copy'], b['error_copy'])
        self.assertIsNone(a['continuation'])
        self.assertIsNone(b['continuation'])

    def test_distinct_error_layouts_and_success_continuations(self):
        self.assertEqual([r['error_copy']['destination'] for r in self.rows],
                         [[0, 32], [8, 40], [8, 40], [8, 40], [8, 40]])
        self.assertEqual(self.rows[0]['error_copy']['discriminator'], 'zero qword at +32')
        for row in self.rows[3:]:
            self.assertEqual(row['error_copy']['discriminator'],
                             'qword 0x8000000000000001 at +0')
        self.assertEqual([r['continuation']['target'] if r['continuation'] else None
                          for r in self.rows], [0x5824b60, None, None, 0x4de6470, 0x5825bb0])

        self.assertEqual([r['error_jump']['target'] if r['error_jump'] else None
                          for r in self.rows], [0x4e04f70, None, None, 0x5968ec3, 0x5ad0c60])

    def test_actual_window_corruption_and_truncation(self):
        data = bytearray(self.data)
        for row in self.rows:
            for window in (row['call'], row['tag_test'], row['windows'][-1]):
                pos, va = window['file_offset'], window['va']
                extent = (row['fde']['start'], row['fde']['end'])
                data[pos] ^= 1
                with self.subTest(va=hex(va)), self.assertRaisesRegex(ValueError, 'Instruction mismatch'):
                    subject.checked_window(data, self.text, extent, va, window['bytes'])
                data[pos] ^= 1
                with self.assertRaisesRegex(ValueError, 'outside caller FDE'):
                    subject.checked_window(data, self.text, (va, va + 1), va, window['bytes'])

    def test_signed_jne_displacements(self):
        self.assertEqual(subject.jne_target(0x1000, bytes.fromhex('75fe')), 0x1000)
        self.assertEqual(subject.jne_target(0x1000, bytes.fromhex('0f85faffffff')), 0x1000)
        with self.assertRaises(ValueError):
            subject.jne_target(0x1000, bytes.fromhex('7400'))

    def test_jne_target_rel32_displacement_with_75_byte(self):
        # A rel32 tag-test window whose disp32 carries 0x75 at
        # byte -2 was decoded as a short JNE with disp8 0x00.
        window = bytes.fromhex('807c2408010f8500007500')
        self.assertEqual(subject.jne_target(0x1000, window),
                         0x1000 + 11 + 0x750000)
        # The short tag-test window and bare forms are unchanged.
        short = bytes.fromhex('807c240801751f')
        self.assertEqual(subject.jne_target(0x1000, short),
                         0x1000 + 7 + 0x1f)
        self.assertEqual(subject.jne_target(0x1000, bytes.fromhex('75fe')),
                         0x1000)
        self.assertEqual(
            subject.jne_target(0x1000, bytes.fromhex('0f85faffffff')),
            0x1000)

    def test_jne_target_refuses_non_qword_address_and_window(self):
        class Evil(int):
            def __add__(self, other):
                return 0x9999
        for address, instruction in (
                (True, bytes.fromhex('7500')),
                (1 << 64, bytes.fromhex('7500')),
                (-0x1000, bytes.fromhex('7500')),
                (Evil(0x1000), bytes.fromhex('75fe')),
                ((1 << 64) - 1, bytes.fromhex('7505')),
                (0x1000, bytearray.fromhex('75fe')),
                (0x1000, b'\x75')):
            with self.assertRaises(ValueError):
                subject.jne_target(address, instruction)

    def test_wrong_digest_rejected(self):
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            subject.collect(b'wrong target')

    def test_packet_regeneration(self):
        expected = (PACKET / 'records.json').read_text()
        self.assertEqual(json.dumps(self.result, indent=2) + '\n', expected)



class Surrogate0145Test(unittest.TestCase):
    def test_refuses_surrogate_text_0145(self):
        # Malformed text/input passed unchecked, so the outcome
        # carried text that cannot be written as UTF-8 (or died
        # raw) instead of refusing the input itself.
        import re001_checked_read32_callers_115 as _mod0145
        with self.assertRaisesRegex(ValueError, "UTF-8"):
            _mod0145.checked_window(b'', {}, (0, 10), 0, '\ud800')
        self.assertEqual(
            _mod0145.checked_window(b'\x90', {'offset': 0, 'address': 0},
                                    (0, 10), 0, '90'),
            {'va': 0, 'file_offset': 0, 'bytes': '90'})
if __name__ == '__main__':
    unittest.main()
