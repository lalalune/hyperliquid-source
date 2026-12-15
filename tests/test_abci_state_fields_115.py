"""Node #115 Exchange field names and abci hash slots. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import abci_state_fields_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-state-fields-115/evidence.json'


class AbciStateFieldsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_table(self):
        fields = {f['name']: f['hash_slot_box_offset'] for f in self.result['fields']}
        self.assertEqual(len(fields), 59)
        self.assertEqual(fields['locus'], 'Locus group')
        self.assertEqual(fields['scheduled_freeze_height'], '0x10e8')
        self.assertEqual(fields['staking'], '0x3f08')
        self.assertEqual(fields['c_staking'], '0xd88')
        self.assertEqual(fields['lhvt'], '0x3d98')
        self.assertEqual(fields['advt'], '0x3e50')
        self.assertEqual(fields['msc'], '0x3908')
        self.assertEqual(self.result['msc_span'], ['0x3908', '0x3a00'])
        self.assertEqual([n for n, _ in self.result['single_byte_fields']],
                         ['spot_disabled', 'evm_enabled', 'hip3_no_cross', 'dex_abstraction_enabled'])
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_committed_packet_matches(self):
        self.assertEqual(packet.render(self.result), PACKET.read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(packet.main(['--out', tmp, '--check']), 0)

    def _patch(self, va, new):
        sec = next(s for s in sections(self.data)
                   if s['type'] != 8 and s['address'] <= va < s['address'] + s['size'])
        off = sec['offset'] + va - sec['address']
        broken = bytearray(self.data)
        broken[off:off + len(new)] = new
        return bytes(broken)

    def _rejects(self, data):
        with self.assertRaises(ValueError):
            packet.bind(data, self.fdes)

    def test_pool_rejected(self):
        # locus -> Locus
        self._rejects(self._patch(packet.POOL, b'L'))

    def test_locus_index_rejected(self):
        # xor ecx, ecx -> mov cl, 1
        self._rejects(self._patch(0x5477b69, b'\xb1\x01'))

    def test_advt_compare_rejected(self):
        # advt -> advu
        self._rejects(self._patch(0x5477ee8 + 5, b'\x75'))

    def test_msc_index_rejected(self):
        # mov cl, 0x3a -> 0x3b
        self._rejects(self._patch(0x5477c5a + 1, b'\x3b'))

    def test_unknown_index_rejected(self):
        # mov cl, 0x3b -> 0x3c
        self._rejects(self._patch(0x5478203 + 1, b'\x3c'))

    def test_bridge2_jump_rejected(self):
        # je rel32 + 0x10: lands off the bridge2 return block
        self._rejects(self._patch(0x5477b84 + 2, b'\xbb'))

    def test_builder_census_rejected(self):
        # first lea [r15+0x7c0] -> lea [r14+0x7c0]
        self._rejects(self._patch(0x4e34d06 + 2, b'\x86'))

    def test_msc_span_rejected(self):
        # last lea [r15+0x3908] -> [r15+0x39b0]: the pair is no longer inside msc
        self._rejects(self._patch(0x4e35146 + 3, b'\xb0\x39'))


class ExactRecordTests(unittest.TestCase):
    """Exact-read gates: aliases and malformed records are refused, never credited."""

    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_genuine_control(self):
        self.assertEqual(len(self.result['fields']), 59)
        self.assertEqual(packet.render(self.result), PACKET.read_bytes())
        self.assertEqual(packet.index_at(self.data, 0x5477ba1), 9)

    def test_bytearray_data_refused(self):
        with self.assertRaises(ValueError):
            packet.bind(bytearray(self.data), self.fdes)
        with self.assertRaises(ValueError):
            packet.pool(bytearray(self.data))
        with self.assertRaises(ValueError):
            packet.bind(None, self.fdes)

    def test_fdes_aliases_refused(self):
        float_start = [dict(f) for f in self.fdes]
        float_start[0]['start'] = float(float_start[0]['start'])
        with self.assertRaises(ValueError):
            packet.bind(self.data, float_start)
        missing_end = [dict(f) for f in self.fdes]
        del missing_end[0]['end']
        with self.assertRaises(ValueError):
            packet.bind(self.data, missing_end)
        with self.assertRaises(ValueError):
            packet.bind(self.data, tuple(self.fdes))

    def test_malformed_records_refused_cleanly(self):
        with self.assertRaises(ValueError):
            packet.index_at(self.data, float(0x5477ba1))
        with self.assertRaises(ValueError):
            packet.index_at(self.data, -1)
        with self.assertRaises(ValueError):
            packet.main(123)
        with self.assertRaises(ValueError):
            packet.generate(binary='hl-node')

    def test_path_subclass_and_negative_counts_refused(self):
        class SubPath(Path):
            pass

        with self.assertRaises(ValueError):
            packet.generate(binary=SubPath(packet.TARGET))
        with self.assertRaises(ValueError):
            packet.generate(output=SubPath(packet.PACKET))
        bad = packet.bind(self.data, self.fdes)
        bad['fields'][0]['index'] = -1
        with self.assertRaises(ValueError):
            packet.render(bad)
        bad2 = packet.bind(self.data, self.fdes)
        bad2['name_pool']['names'] = -1
        with self.assertRaises(ValueError):
            packet.render(bad2)
        bad3 = packet.bind(self.data, self.fdes)
        bad3['matcher']['unknown_field_index'] = -1
        with self.assertRaises(ValueError):
            packet.render(bad3)

    def test_render_exactness(self):
        with self.assertRaises(ValueError):
            packet.render(None)
        bad = packet.bind(self.data, self.fdes)
        bad['gates_changed'] = 1
        with self.assertRaises(ValueError):
            packet.render(bad)
        bad2 = packet.bind(self.data, self.fdes)
        bad2['fields'][3]['index'] = True
        with self.assertRaises(ValueError):
            packet.render(bad2)


if __name__ == '__main__':
    unittest.main()
