"""Node #115 ExchangeMisc field i as Option<(u64, bool)>. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import field_i_stop_kind_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-field-i-stop-kind-115/evidence.json'


class FieldIStopKindTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_type_and_arms(self):
        self.assertTrue(self.result['type'].startswith('Option<(u64, bool)>'))
        self.assertEqual(self.result['arm_table']['1']['begin A'], True)
        self.assertEqual(self.result['arm_table']['0']['quorum-entry builder A'], True)
        self.assertFalse(any(self.result['arm_table']['2'].values()))
        self.assertEqual(self.result['sha256'], packet.SHA256)

    def test_arms_reads_byte_at_native_width(self):
        # 0x100 / -0x100 spell byte 0, 0x101 byte 1, 0x102 byte 2 (None).
        self.assertTrue(packet.arms('Some((h, false))', 0x100))
        self.assertTrue(packet.arms('Some((h, false))', -0x100))
        self.assertTrue(packet.arms('Some((h, true))', 0x101))
        self.assertFalse(packet.arms('Some((h, true))', 0x102))
        self.assertFalse(packet.arms('Some((h, false))', 0x102))
        for bad in (True, 0.0, '0', None):
            with self.assertRaises(ValueError):
                packet.arms('Some((h, false))', bad)
        with self.assertRaises(ValueError):
            packet.arms('bogus', 0)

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

    def test_none_byte_rejected(self):
        self._rejects(self._patch(0x47923c3 + 3, b'\x03'))

    def test_false_arm_rejected(self):
        self._rejects(self._patch(0x3482435, b'\xb0\x00'))

    def test_true_arm_rejected(self):
        self._rejects(self._patch(0x3482549 + 1, b'\x02'))

    def test_and_mask_rejected(self):
        self._rejects(self._patch(0x47929d6 + 1, b'\x03'))

    def test_tuple_text_rejected(self):
        self._rejects(self._patch(0x7a0390 + 2, b'T'))

    def test_bool_table_rejected(self):
        self._rejects(self._patch(packet.BOOL_TABLE + 2 * 4, b'\x00'))

    def test_begin_site_rejected(self):
        self._rejects(self._patch(0x5483903 + 7, b'\x02'))

    def test_builder_site_rejected(self):
        self._rejects(self._patch(0x548bfc9 + 8, b'\x01'))


class ExactTypeControls(unittest.TestCase):
    def test_exact_operand_types(self):
        import struct
        from unittest import mock
        class ResultDict(dict): pass
        class FdesList(list): pass
        table = struct.pack('<4i', 0, 0, 0x3482435 - packet.BOOL_TABLE,
                            0x3482549 - packet.BOOL_TABLE)
        def fake_read(d, va, n):
            if va == packet.BOOL_TABLE: return table
            if va == packet.TUPLE_TEXT[0]: return packet.TUPLE_TEXT[1]
            return b''
        with mock.patch.object(packet, 'fixed', lambda *a: None), \
             mock.patch.object(packet, 'relative_relocations', lambda d: dict(packet.SLOTS)), \
             mock.patch.object(packet, 'read_va', fake_read):
            self.assertEqual(packet.bind(bytes(64), [])['sha256'], packet.SHA256)
            for args in ((bytearray(64), []), (bytes(64), FdesList())):
                with self.assertRaises(ValueError):
                    packet.bind(*args)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))



class ExactEvidenceRenderTests(unittest.TestCase):
    def test_render_refuses_inexact_evidence(self):
        for bad in ({'a': (1,)}, {1: 'a'}, {'a': float('nan')},
                    {'a': 1.5}, {'a': b'x'}, {'a': [{'b': (2,)}]},
                    {'a': '\ud800'}):
            with self.assertRaises(ValueError):
                packet.render(bad)
        self.assertEqual(packet.render({'a': [1, True, None, 'x']}),
                         b'{\n  "a": [\n    1,\n    true,\n    null,\n'
                         b'    "x"\n  ]\n}\n')
    def test_arm_rule_must_be_exact_str(self):
        class Rule(str):
            pass
        with self.assertRaises(ValueError):
            packet.arms(Rule('Some((h, true))'), 1)
        self.assertTrue(packet.arms('Some((h, true))', 1))

    def test_pinned_tables_read_only(self):
        with self.assertRaises(TypeError):
            packet.FIXED[0x47923bf] = '0000'
        with self.assertRaises(TypeError):
            packet.SLOTS[0x64e2580] = 0


class FieldIStopKindRenderCycleTest(unittest.TestCase):
    def test_cyclic_evidence_refuses_shared_renders(self):
        # The recursive render check had no cycle guard: a cyclic
        # exact dict/list recursed until RecursionError instead of
        # refusing with ValueError. A shared acyclic sub-record
        # still renders in each place it appears.
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        shared = {'x': 1}
        self.assertEqual(
            packet.render({'a': shared, 'b': shared}),
            b'{\n  "a": {\n    "x": 1\n  },\n  "b": {\n    "x": 1\n  }\n}\n')
        cyclic = {}
        cyclic['self'] = cyclic
        with self.assertRaises(ValueError):
            packet.render(cyclic)
        loop = []
        loop.append(loop)
        with self.assertRaises(ValueError):
            packet.render({'a': loop})


if __name__ == '__main__':
    unittest.main()
