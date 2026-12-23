"""Node #115 abci digest hash (BLAKE3) and its input builder. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import abci_digest_hash_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-digest-hash-115/evidence.json'


class AbciDigestHashTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_blake3(self):
        b3 = self.result['hash_fn']['blake3']
        self.assertIn('13 Location refs', b3['update'])
        self.assertIn('0x6a09e667', b3['iv'])
        self.assertEqual(self.result['digest_fn']['location'], 'l1/src/abci/abci_hash.rs:28:37')
        self.assertEqual(self.result['digest_fn']['direct_callers'], ['0x5a07fce'])
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_builder(self):
        build = self.result['build_fn']
        self.assertEqual(build['r15_lea_rax_entries_before_alloc'], 73)
        self.assertTrue(build['slots'].startswith('59 x 0x18'))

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

    def test_iv_rejected(self):
        # first IV word 0x6a09e667 -> 0x6a09e666
        self._rejects(self._patch(packet.IV, struct.pack('<I', 0x6a09e666)))

    def test_platform_rejected(self):
        # mov al, 4 -> mov al, 5
        self._rejects(self._patch(0x160beff + 1, b'\x05'))

    def test_update_slot_rejected(self):
        # call [slot 0x64df510] -> [slot 0x64df518]
        self._rejects(self._patch(0x41c5387 + 2, struct.pack('<i', 0x231a183 + 8)))

    def test_blake3_path_rejected(self):
        # blake3/src/lib.rs -> blake4
        self._rejects(self._patch(packet.BLAKE3_LIB[0] + len(b'/home/ubuntu/hl/code_Mainnet/z_vendor/blake'), b'4'))

    def test_location_line_rejected(self):
        # abci_hash.rs:28 -> :29
        self._rejects(self._patch(packet.ABCI_HASH_LOC + 16, b'\x1d'))

    def test_height_offset_rejected(self):
        # mov rax, [r15+0x28] -> [r15+0x30]
        self._rejects(self._patch(0x548dbc7 + 3, b'\x30'))

    def test_slot_count_rejected(self):
        # cap 0x3b -> 0x3c
        self._rejects(self._patch(0x4e352fd + 5, b'\x3c'))

    def test_parts_result_rejected(self):
        # cmp al, 4 -> cmp al, 5
        self._rejects(self._patch(0x4e35329 + 1, b'\x05'))



class ExactTypeControls(unittest.TestCase):
    def test_lea_census_and_tables_require_exact_types(self):
        from unittest import mock
        code = b'\x48\x8d\x05\xf9\x00\x00\x00'
        with mock.patch.object(packet, 'text', lambda data: (0, code)):
            self.assertEqual(packet.lea_refs(b'xx', 0, 7, {0x100}), 1)
            for args in ((bytearray(b'xx'), 0, 7, {0x100}), (b'xx', 0.0, 7, {0x100}),
                         (b'xx', 0, 7.0, {0x100}), (b'xx', 0, 7, {float(0x100)}),
                         (b'xx', False, 7, {0x100})):
                with self.assertRaises(ValueError):
                    packet.lea_refs(*args)
        table = b'\x49\x8d\x87\x0c\x00\x00\x00'
        with mock.patch.object(packet, 'text', lambda data: (0x4e34d06, table)):
            self.assertEqual(packet.field_table(b'xx'), [12])
            with self.assertRaises(ValueError):
                packet.field_table(bytearray(b'xx'))
        slots = b'\x4c\x89\x60\x00'
        with mock.patch.object(packet, 'text', lambda data: (0x4e35173, slots)):
            self.assertEqual(packet.preset_slots(b'xx'), 1)
            with self.assertRaises(ValueError):
                packet.preset_slots(bytearray(b'xx'))


import struct
from unittest import mock


class TruncatedInputRegressionTests(unittest.TestCase):
    def _lea(self, *args, text_ret=(0, b'\x48\x8d\x05\xf9\x00\x00\x00')):
        with mock.patch.object(packet, 'text', lambda data: text_ret):
            return packet.lea_refs(*args)

    def test_lea_refs_refuses_out_of_range_bounds(self):
        self.assertEqual(self._lea(b'xx', 0, 7, {0x100}), 1)
        for args in ((b'xx', -7, 7, {0x100}), (b'xx', 7, 0, {0x100}), (b'xx', 0, 0x10000, {0x100}),
                     (b'xx', 0, 7, None), (b'xx', 0, 7, [0x100]), (b'xx', 0, 7, {0x100: 1})):
            with self.assertRaises(ValueError):
                self._lea(*args)

    def test_field_table_refuses_truncated_and_aliased_ranges(self):
        full = b'\x49\x8d\x87\x0c\x00\x00\x00'
        with mock.patch.object(packet, 'text', lambda data: (0x4E34D06, full)):
            self.assertEqual(packet.field_table(b'xx'), [12])
        for text_ret in ((0x4E34D06, b'\x49\x8d\x87\x0c'), (0x4E40000, full * 4), (0x4E34D06 + 7, full * 73)):
            with mock.patch.object(packet, 'text', lambda data, r=text_ret: r):
                with self.assertRaises(ValueError):
                    packet.field_table(b'xx')
        with mock.patch.object(packet, 'text', lambda data: (0x4E40000, b'\x4c\x89\x60\x00' * 4)):
            with self.assertRaises(ValueError):
                packet.preset_slots(b'xx')

    def _bind(self, fdes, rel_extra=None):
        rel = dict(packet.SLOTS)
        rel[packet.ABCI_HASH_LOC] = 0x900000
        if rel_extra is not None:
            rel = rel_extra

        def fake_read_va(d, va, n):
            if type(va) is not int:
                raise TypeError('slice indices must be integers')
            if va == packet.IV:
                return struct.pack('<8I', *packet.BLAKE3_IV)
            if va == packet.BLAKE3_LIB[0]:
                return packet.BLAKE3_LIB[1]
            if va == packet.LOG[0]:
                return packet.LOG[1]
            if va == packet.ABCI_HASH_LOC + 8:
                return struct.pack('<QII', 22, 28, 37)
            if va == 0x900000:
                return b'l1/src/abci/abci_hash.rs'
            raise ValueError('no va')

        with mock.patch.object(packet, 'fixed', lambda *a: None), \
                mock.patch.object(packet, 'rip_target', lambda d, va, p, l: next(x[3] for x in packet.REFERENCES if x[0] == va)), \
                mock.patch.object(packet, 'relative_relocations', lambda d: rel), \
                mock.patch.object(packet, 'read_va', fake_read_va), \
                mock.patch.object(packet, 'lea_refs', lambda d, s, e, t: 13), \
                mock.patch.object(packet, 'direct_calls', lambda d, fn: [0x5A07FCE] if fn == packet.DIGEST else [0x4E46129, 0x4E461C9] if fn == packet.BUILD else []), \
                mock.patch.object(packet, 'field_table', lambda d: [0x7C0] * 73), \
                mock.patch.object(packet, 'preset_slots', lambda d: 59):
            return packet.bind(b'xx', fdes)

    def test_bind_validates_update_fde_and_location(self):
        good = [{'start': packet.UPDATE, 'end': packet.UPDATE + 0x100}]
        self.assertEqual(self._bind(good)['task'], 'RE-008')
        self.assertEqual(self._bind(good + [{'start': 0x600000}])['task'], 'RE-008')
        for bad in ([{'end': 1}] + good, [{'start': 0x1000, 'end': 0x2000}],
                    [{'start': float(packet.UPDATE), 'end': packet.UPDATE + 0x100}], None):
            with self.assertRaises(ValueError):
                self._bind(bad)
        with self.assertRaises(ValueError):
            self._bind(good, rel_extra=dict(packet.SLOTS))

    def test_respelled_fde_fields_refuse(self):
        # A str-subclass key hash-equal to 'start'/'end' in an
        # fde record supplied that field to bind() through dict
        # lookup. Exact stored keys behave the same.
        class Resp(str):
            pass

        def respell(record, field):
            record = dict(record)
            record[Resp(field)] = record.pop(field)
            return record

        good = [{'start': packet.UPDATE, 'end': packet.UPDATE + 0x100}]
        self.assertEqual(self._bind(good)['task'], 'RE-008')
        with self.assertRaises(ValueError):
            self._bind([respell(good[0], 'start')])
        with self.assertRaises(ValueError):
            self._bind([respell(good[0], 'end')])

    def test_render_rejects_fabricated_values(self):
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        for bad in ({'a': b'x'}, {1: 'a'}, {'a': 1.5}, {'a': [{'b': b'x'}]}):
            with self.assertRaises(ValueError):
                packet.render(bad)

    def test_render_refuses_non_dict(self):
        with self.assertRaises(ValueError):
            packet.render([1, 2])


class RenderCycleTest(unittest.TestCase):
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


class AbciDigestHashSurrogateRenderTest(unittest.TestCase):
    def test_render_refuses_surrogate_text(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 instead of refusing.
        self.assertEqual(packet.render({'a': 'x'}),
                         b'{\n  "a": "x"\n}\n')
        for bad in ({'a': '\ud800'}, {'\ud800': 1}, {'a': ['\udfff']}):
            with self.assertRaises(ValueError):
                packet.render(bad)

if __name__ == '__main__':
    unittest.main()
