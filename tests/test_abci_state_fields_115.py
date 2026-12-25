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



class ExactTypeControls(unittest.TestCase):
    def test_index_and_fde_extents_require_exact_types(self):
        from unittest import mock
        idx = {rva: i for _, _, _, rva, i in packet.MATCH_PINS}
        idx.update({block: i for _, _, _, _, block, i in packet.JE_PINS})
        idx[0x5478203] = packet.UNKNOWN_INDEX
        body = b'\x49\x8d\x87\x00\x00\x00\x00' * 73
        with mock.patch.object(packet, 'read_va', lambda data, va, n: b'\xb1\x09'), \
                mock.patch.object(packet, 'fixed', lambda *a: None), \
                mock.patch.object(packet, 'rip_target',
                                  lambda data, va, p, n: next(b for _, _, _, j, b, _ in packet.JE_PINS if j == va)), \
                mock.patch.object(packet, 'text', lambda data: (packet.BUILDER[0], body)):
            self.assertEqual(packet.index_at(b'xx', 0x1000), 9)
            for data, va in ((bytearray(b'xx'), 0x1000), (b'xx', True), (b'xx', float(0x1000))):
                with self.assertRaises(ValueError):
                    packet.index_at(data, va)
            real_index_at = packet.index_at
            with mock.patch.object(packet, 'index_at', lambda data, va: idx[va]):
                fdes = [{'start': packet.MATCHER[0], 'end': packet.MATCHER[1]}]
                self.assertEqual(packet.matcher(b'', fdes)['locus'], 0)
                for bad in ({'start': float(packet.MATCHER[0]), 'end': packet.MATCHER[1]},
                            {'start': packet.MATCHER[0], 'end': float(packet.MATCHER[1])}):
                    with self.assertRaises(ValueError):
                        packet.matcher(b'', [bad])
            fdes = [{'start': packet.BUILDER[0], 'end': packet.BUILDER[1]}]
            group, slots = packet.builder(b'', fdes)
            self.assertEqual((len(group), len(slots)), (15, 58))
            for bad in ({'start': float(packet.BUILDER[0]), 'end': packet.BUILDER[1]},
                        {'start': packet.BUILDER[0], 'end': float(packet.BUILDER[1])}):
                with self.assertRaises(ValueError):
                    packet.builder(b'', [bad])


class ExactShapeTests(unittest.TestCase):
    def test_exact_image_fdes_and_result_shapes(self):
        with self.assertRaises(ValueError):
            packet.pool(bytearray(b''))
        with self.assertRaises(ValueError):
            packet.bind(bytearray(b''), [])
        with self.assertRaises(ValueError):
            packet.bind(b'', {})
        class FdeDict(dict):
            pass
        for fn, extent in ((packet.matcher, packet.MATCHER), (packet.builder, packet.BUILDER)):
            with self.assertRaises(ValueError):
                fn(b'', {'start': extent[0], 'end': extent[1]})
            with self.assertRaises(ValueError):
                fn(b'', [FdeDict(start=extent[0], end=extent[1])])
            with self.assertRaises(ValueError):
                fn(bytearray(b''), [{'start': extent[0], 'end': extent[1]}])
        with self.assertRaises(ValueError):
            packet.render([])
        class ResultDict(dict):
            pass
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')


from unittest import mock


class TruncatedInputRegressionTests(unittest.TestCase):
    def test_index_at_refuses_short_reads(self):
        with mock.patch.object(packet, 'read_va', lambda d, va, n: b'\xb1\x09'), \
                mock.patch.object(packet, 'fixed', lambda *a: None):
            self.assertEqual(packet.index_at(b'xx', 0x1000), 9)
        for raw in (b'\xb1', b''):
            with mock.patch.object(packet, 'read_va', lambda d, va, n, r=raw: r), \
                    mock.patch.object(packet, 'fixed', lambda *a: None):
                with self.assertRaises(ValueError):
                    packet.index_at(b'xx', 0x1000)

    def test_builder_refuses_truncated_and_aliased_ranges(self):
        body73 = b'\x49\x8d\x87\x00\x00\x00\x00' * 73
        fdes = [{'start': packet.BUILDER[0], 'end': packet.BUILDER[1]}]
        with mock.patch.object(packet, 'text', lambda d: (packet.BUILDER[0], body73)):
            self.assertEqual(len(packet.builder(b'', fdes)[1]), 58)
        for text_ret in ((packet.BUILDER[0], body73 + b'\x49\x8d\x87'),
                         (packet.BUILDER[0] + 511, body73),
                         (packet.BUILDER[0] - 0x100, body73[:100])):
            with mock.patch.object(packet, 'text', lambda d, r=text_ret: r):
                with self.assertRaises(ValueError):
                    packet.builder(b'', fdes)

    def test_render_rejects_fabricated_values(self):
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        for bad in ({'a': b'x'}, {1: 'a'}, {'a': 1.5}, {'a': [{'b': b'x'}]}):
            with self.assertRaises(ValueError):
                packet.render(bad)

    def test_render_allows_bind_tuple_starts(self):
        self.assertIn(b'"locus"', packet.render({'s': [('locus', '0x1')]}))

class ExactFdeFieldKeysTests(unittest.TestCase):
    def test_respelled_fde_start_end_do_not_supply_extent(self):
        class Resp(str):
            pass

        body73 = b'\x49\x8d\x87\x00\x00\x00\x00' * 73
        exact = {'start': packet.BUILDER[0], 'end': packet.BUILDER[1]}
        for field in ('start', 'end'):
            respelled = {Resp(k) if k == field else k: v
                         for k, v in exact.items()}
            with mock.patch.object(
                    packet, 'text',
                    lambda d: (packet.BUILDER[0], body73)):
                with self.assertRaises(ValueError):
                    packet.builder(b'', [respelled])
            with self.assertRaises(ValueError):
                packet.matcher(b'', [{Resp(k) if k == field else k: v
                                      for k, v in
                                      {'start': packet.MATCHER[0],
                                       'end': packet.MATCHER[1]}.items()}])
        # A respelled record that does not spell the extent is a
        # non-hit, and the exact record still binds.
        other = {Resp('start'): 0, Resp('end'): 1}
        with mock.patch.object(
                packet, 'text', lambda d: (packet.BUILDER[0], body73)):
            self.assertEqual(
                len(packet.builder(b'', [other, exact])[1]), 58)



class AbciStateFieldsRenderCycleTest(unittest.TestCase):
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



class AbciStateFieldsSurrogateRenderTest(unittest.TestCase):
    def test_render_refuses_surrogate_text(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 instead of refusing.
        self.assertEqual(packet.render({'a': 'x'}), b'{\n  "a": "x"\n}\n')
        for bad in ({'a': '\ud800'}, {'\ud800': 1}, {'a': ['\udfff']}):
            with self.assertRaises(ValueError):
                packet.render(bad)


if __name__ == '__main__':
    unittest.main()
