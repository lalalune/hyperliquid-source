"""Node #115 line framer census. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
import line_framer_census_115 as packet  # noqa: E402

PACKET = ROOT / 'research/work-items/RE-008-line-framer-census-115/evidence.json'


class LineFramerCensusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_census(self):
        r = self.result
        self.assertEqual((r['call_sites'], r['functions']), (96, 96))
        self.assertEqual(r['classes'], {'bare': 36, 'bracket_other': 6, 'time_writer': 21, 'twin_time': 33})
        self.assertEqual(r['bracket_first_value_writers'],
                         {'0x2506050': 29, '0x4779470': 4, '0x4e2d7f0': 2, '0x3d3f240': 1,
                          '0x3d40850': 1, '0x50fc010': 1, '0x50a3510': 1})
        self.assertEqual(r['name_ties_within_two_call_levels'], {'0x50e50b0': ['visor_abci_states']})
        self.assertFalse(r['gates_changed'])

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

    def test_twin_a_quote_rejected(self):
        self._rejects(self._patch(0x2506079 + 3, b'\x27'))

    def test_twin_b_quote_rejected(self):
        self._rejects(self._patch(0x47794ad + 3, b'\x27'))

    def test_display_a_letter_rejected(self):
        # 'T' -> 'U'
        self._rejects(self._patch(0x26a1394 + 1, b'\x55'))

    def test_display_b_letter_rejected(self):
        self._rejects(self._patch(0x4783144 + 1, b'\x55'))

    def test_twin_a_display_ref_rejected(self):
        self._rejects(self._patch(0x25060a0 + 3, b'\x00'))

    def test_hex_prefix_rejected(self):
        # "0x" -> "0X"
        self._rejects(self._patch(0x4e2d811 + 6, b'\x58'))

    def test_hex_table_ref_rejected(self):
        self._rejects(self._patch(0x3d3f283 + 3, b'\x00'))

    def test_display_time_slot_rejected(self):
        self._rejects(self._patch(0x478316b + 2, b'\x00'))



class ExactTypeControls(unittest.TestCase):
    def test_index_frame_calls_display_name_ancestor_render_exact(self):
        import struct
        from unittest import mock
        class LeasDict(dict):
            pass
        class CallsDict(dict):
            pass
        class ResultDict(dict):
            pass
        code = b'\xe8' + struct.pack('<i', 0x100 - 5) + b'\x90' * 20
        lea = b'\x48\x8d\x05' + struct.pack('<i', 0x200 - 7) + b'\x90' * 20
        self.assertEqual(packet.index_calls(0, code), {0x100: [0]})
        self.assertEqual(packet.index_leas(0, lea), {0x200: [0]})
        find = packet.frame_finder([{'start': 0, 'end': 16}])
        self.assertEqual(find(5), (0, 16))
        self.assertEqual(packet.calls_in(0, code, 0, len(code)), [(0, 0x100)])
        raw = bytearray(0x60)
        raw[0x13:0x15] = b'\xff\x15'
        raw[0x24:0x29] = b'\xbe\x54\x00\x00\x00'
        raw[0x4b:0x4d] = b'\xff\x25'
        with mock.patch.object(packet, 'read_va', lambda data, va, size: bytes(raw)), \
                mock.patch.object(packet, 'rip_target',
                                  lambda data, va, prefix, length: packet.DATE_SLOT if prefix == b'\xff\x15' else packet.TIME_SLOT):
            self.assertEqual(packet.display_steps(b'x', 0), (packet.DATE_SLOT, packet.TIME_SLOT))
            for args in ((bytearray(b'x'), 0), (b'x', 0.0)):
                with self.assertRaises(ValueError):
                    packet.display_steps(*args)
        blob = b'mempool_txs'
        secs = [{'name': '.rodata', 'offset': 0, 'size': len(blob), 'address': 0x1000}]
        with mock.patch.object(packet, 'sections', lambda data: secs):
            self.assertEqual(packet.name_functions(blob, {0x1000: [7]}, lambda site: (0x2000, 0x2010)),
                             {'mempool_txs': {0x2000}})
            for args in ((bytearray(blob), {0x1000: [7]}), (blob, LeasDict({0x1000: [7]}))):
                with self.assertRaises(ValueError):
                    packet.name_functions(args[0], args[1], lambda site: (0x2000, 0x2010))
        self.assertEqual(packet.ancestors(0x1000, {0x1000: [0x2005]},
                                          lambda c: (0x2000, 0x2010), 1), {0x1000, 0x2000})
        for fn, args in ((packet.index_calls, (0.0, code)),
                         (packet.index_calls, (0, bytearray(code))),
                         (packet.index_leas, (0.0, lea)),
                         (packet.index_leas, (0, bytearray(lea))),
                         (packet.frame_finder, (({'start': 0, 'end': 16},),)),
                         (find, (5.0,)),
                         (packet.calls_in, (True, code, 0, len(code))),
                         (packet.calls_in, (0, bytearray(code), 0, len(code))),
                         (packet.calls_in, (0, code, True, len(code))),
                         (packet.calls_in, (0, code, 0, True)),
                         (packet.ancestors, (float(0x1000), {0x1000: [0x2005]}, lambda c: (0x2000, 0x2010), 1)),
                         (packet.ancestors, (0x1000, CallsDict({0x1000: [0x2005]}), lambda c: (0x2000, 0x2010), 1)),
                         (packet.ancestors, (0x1000, {0x1000: [0x2005]}, lambda c: (0x2000, 0x2010), True))):
            with self.assertRaises(ValueError):
                fn(*args)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))

    def test_respelled_fde_fields_refuse(self):
        # A str-subclass key hash-equal to 'start'/'end' in an
        # fde record supplied that field to frame_finder() through dict
        # lookup. Exact stored keys behave the same.
        class Resp(str):
            pass

        def respell(record, field):
            record = dict(record)
            record[Resp(field)] = record.pop(field)
            return record

        good = [{'start': 0, 'end': 16}]
        self.assertEqual(packet.frame_finder(good)(5), (0, 16))
        with self.assertRaises(ValueError):
            packet.frame_finder([respell(good[0], 'start')])
        with self.assertRaises(ValueError):
            packet.frame_finder([respell(good[0], 'end')])


class LineFramerCensusRenderCycleTest(unittest.TestCase):
    def test_render_refuses_cyclic_evidence(self):
        # _strict_value recursed with no cycle tracking, so a cyclic
        # exact dict/list died with RecursionError, not ValueError.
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



class DeletedModuleFieldTests(unittest.TestCase):
    def test_deleted_module_fields_refused(self):
        cases = [('_VA_LIMIT', lambda: packet._va(0, 'x')), ('_HEX_RE', lambda: packet._canonical_hex('00', 'x')), ('json', lambda: packet.render({})), ('re', lambda: packet.index_calls(0, b''))]
        for field, call in cases:
            saved = getattr(packet, field)
            delattr(packet, field)
            try:
                with self.assertRaisesRegex(ValueError, 'missing field'):
                    call()
            finally:
                setattr(packet, field, saved)

if __name__ == '__main__':
    unittest.main()
