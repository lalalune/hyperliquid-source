'''RE-001 node #115: committed controls for the LSDA call-site checker.

The checker authenticates artifacts/node/115/hl-node in place, parses
.eh_frame and .gcc_except_table, and re-derives one FDE-bound LSDA header
with its complete call-site table. The target is never executed or copied.
'''

import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from tools import foundation_lsda_call_site as lsda  # noqa: E402

TARGET = os.path.join(ROOT, 'artifacts', 'node', '115', 'hl-node')
PACKET = os.path.join(ROOT, 'research', 'work-items', 'RE-001-node115-lsda-call-site')


def derive_in_root():
    previous = os.getcwd()
    os.chdir(ROOT)
    try:
        return lsda.analyse()
    finally:
        os.chdir(previous)


def load_packet_evidence():
    with open(os.path.join(PACKET, 'evidence.json'), 'r', encoding='utf-8') as handle:
        return json.load(handle)


class LsdaCallSiteTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        if not os.path.isfile(TARGET):
            raise unittest.SkipTest('pinned node #115 target is absent')
        cls.derived = derive_in_root()

    def test_target_identity(self):
        target = self.derived['target']
        self.assertEqual(target['sha256'], lsda.TARGET_SHA256)
        self.assertEqual(target['size'], lsda.TARGET_SIZE)
        self.assertEqual(target['release'], 115)

    def test_recorded_target_matches_binary(self):
        evidence = load_packet_evidence()
        self.assertEqual(evidence['target']['sha256'], self.derived['target']['sha256'])
        self.assertEqual(evidence['target']['size'], self.derived['target']['size'])

    def test_selected_fde_extent_and_range(self):
        fde = self.derived['fde']
        self.assertEqual(fde['entry'], '0x14193f0')
        self.assertEqual(fde['end'], '0x1419618')
        self.assertEqual(fde['range'], 552)
        self.assertEqual(fde['initial_location_encoding'], '0x1b')

    def test_call_site_table_covers_declared_length(self):
        record = self.derived['lsda']
        sites = record['call_sites']
        header = record['header']
        self.assertEqual(len(sites), 4)
        self.assertEqual(header['call_site_encoding'], 1)
        self.assertEqual(header['call_site_table_length'], 21)
        self.assertEqual(sum(site['byte_length'] for site in sites), 518)
        self.assertEqual(len(bytes.fromhex(record['call_site_table_bytes_hex'])), 21)

    def test_negative_controls_discriminate(self):
        controls = self.derived['negative_controls']
        self.assertEqual([entry['control'] for entry in controls],
                         ['eh-frame-record-length-overflow',
                          'lsda-pointer-outside-section',
                          'call-site-table-truncated',
                          'declared-table-length-shortened'])
        self.assertEqual([entry['outcome'] for entry in controls], ['rejected'] * 4)

    def test_packet_evidence_matches_derivation(self):
        path = os.path.join(PACKET, 'evidence.json')
        self.assertTrue(os.path.isfile(path), 'packet evidence.json is missing')
        problems = lsda.compare_recorded(load_packet_evidence()['derived'], self.derived)
        self.assertEqual(problems, [])

    def test_committed_checker_accepts_packet(self):
        self.assertEqual(lsda.main(['--target', TARGET, '--packet', PACKET]), 0)

    def test_committed_checker_rejects_corrupted_record(self):
        evidence = load_packet_evidence()
        evidence['derived']['fde']['range'] = 553
        with tempfile.TemporaryDirectory() as work:
            with open(os.path.join(work, 'evidence.json'), 'w', encoding='utf-8') as handle:
                json.dump(evidence, handle)
            self.assertEqual(lsda.main(['--target', TARGET, '--packet', work]), 1)



class ReadEncodedExactGateTest(unittest.TestCase):
    """Synthetic controls; no pinned target needed."""

    class SubInt(int):
        pass

    def test_exact_controls_unchanged(self):
        self.assertEqual(lsda.read_encoded(b'\x00', 0, 0xFF, 0x1000),
                         (None, 0, False))
        self.assertEqual(lsda.read_encoded(b'\x34\x12', 0, 0x02, 0x1000),
                         (0x1234, 2, False))
        # DW_EH_PE_pcrel | DW_EH_PE_sdata4: 0x1000 + (-4).
        self.assertEqual(
            lsda.read_encoded(b'\xfc\xff\xff\xff', 0, 0x1B, 0x1000),
            (0xFFC, 4, False))

    def test_omit_aliases_are_refused(self):
        # 255.0 and an int subclass alias PE_OMIT under ==; neither is
        # the exact encoding byte.
        for encoding in (255.0, self.SubInt(0xFF), True, '255'):
            with self.assertRaises(ValueError):
                lsda.read_encoded(b'\x00', 0, encoding, 0x1000)

    def test_blob_and_offset_aliases_are_refused(self):
        for blob in (bytearray(b'\x00'), memoryview(b'\x00'), '\x00', None):
            with self.assertRaises(ValueError):
                lsda.read_encoded(blob, 0, 0xFF, 0x1000)
        for pos in (True, 0.0, self.SubInt(0), -1, 2):
            with self.assertRaises(ValueError):
                lsda.read_encoded(b'\x00', pos, 0xFF, 0x1000)

    def test_addresses_must_be_exact_qwords(self):
        for value in (True, 1.0, self.SubInt(0x1000), -1, 1 << 64):
            with self.assertRaises(ValueError):
                lsda.read_encoded(b'\x00', 0, 0xFF, value)
            with self.assertRaises(ValueError):
                lsda.read_encoded(b'\x00', 0, 0xFF, 0x1000,
                                  datarel_va=value)
            with self.assertRaises(ValueError):
                lsda.read_encoded(b'\x00', 0, 0xFF, 0x1000,
                                  func_va=value)


class CompareRecordedTest(unittest.TestCase):
    """Synthetic controls; no pinned target needed."""

    def test_derived_field_missing_from_record_is_reported(self):
        # Dropping a derived field from evidence.json must not verify:
        # compare_recorded binds the whole derived record, not only the
        # keys the packet chose to keep.
        recorded = {'target': {'sha256': 'abc'}, 'lsda': {'va': '0x1'}}
        derived = {'target': {'sha256': 'abc', 'size': 123},
                   'lsda': {'va': '0x1', 'call_sites': [{'index': 0}]},
                   'cie': {'record_offset': '0x0'}}
        self.assertEqual(lsda.compare_recorded(recorded, derived), [
            '/cie: derived but not recorded',
            '/lsda/call_sites: derived but not recorded',
            '/target/size: derived but not recorded',
        ])

    def test_identical_records_compare_clean(self):
        record = {'target': {'sha256': 'abc', 'size': 123}, 'sites': [1, 2]}
        self.assertEqual(lsda.compare_recorded(record, dict(record)), [])

if __name__ == '__main__':
    unittest.main()
