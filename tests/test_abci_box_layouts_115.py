"""Node #115 abci box layouts differing by a 0xb70-byte insertion. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import abci_box_layouts_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-box-layouts-115/evidence.json'


class AbciBoxLayoutsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_pairs(self):
        p = self.result['pairs']
        self.assertEqual(p['step']['shifted_box_offsets_a'], ['0xb9a', '0x10e8', '0x10f0', '0x2c20', '0x39c8'])
        self.assertEqual(p['freeze_setter']['shifted_box_offsets_a'], ['0x10e8', '0x10f0'])
        self.assertEqual(p['dispatcher']['counts']['field'], 175)
        self.assertIn(['0x54c9a90', '0x54c9b80'], [list(x) for x in p['dispatcher']['paired_functions']])
        self.assertEqual(self.result['shifted_offset_range_a'], ['0x7c0', '0x42af'])
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_committed_packet_matches(self):
        self.assertEqual(packet.render(self.result), PACKET.read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(packet.main(['--out', tmp, '--check']), 0)

    def _offset(self, va):
        sec = next(s for s in sections(self.data)
                   if s['type'] != 8 and s['address'] <= va < s['address'] + s['size'])
        return sec['offset'] + va - sec['address']

    def _patch(self, va, new):
        broken = bytearray(self.data)
        off = self._offset(va)
        broken[off:off + len(new)] = new
        return bytes(broken)

    def _rejects(self, data):
        with self.assertRaises(ValueError):
            packet.bind(data, self.fdes)

    def test_sibling_setter_offset_rejected(self):
        # mov qword [rsi+0x10e8], 1 -> [rsi+0x10e0]
        self._rejects(self._patch(0x54c9af2 + 3, b'\xe0'))

    def test_step_shift_rejected(self):
        # first differing disp in 0x5a08720 moves by 8: no longer a 0xb70 shift
        a0, b0, n = packet.PAIRS['step']
        r = packet.classify(self.data, a0, b0, n, {f['start'] for f in self.fdes})
        s, va, vb = r['field'][0]
        self._rejects(self._patch(b0 + s, struct.pack('<i', vb + 8)))

    def test_dispatcher_exception_rejected(self):
        # add rbx, 0x7c0 -> 0x7c8
        self._rejects(self._patch(0x53a0da6 + 3, b'\xc8'))

    def test_box_size_rejected(self):
        # mov edi, 0x4e38 -> 0x4e40
        self._rejects(self._patch(0x548d82f + 1, b'\x40'))

    def test_insert_offset_rejected(self):
        # lea rdi, [rsp+0x7e0] -> [rsp+0x7e8]
        self._rejects(self._patch(0x548d6f5 + 4, b'\xe8'))

    def test_insert_length_rejected(self):
        # mov edx, 0xb70 -> 0xb78
        self._rejects(self._patch(0x548d6fd + 1, b'\x78'))

    def test_old_box_free_rejected(self):
        # mov esi, 0x42c8 -> 0x42d0
        self._rejects(self._patch(0x548d858 + 1, b'\xd0'))

    def test_setter_call_rejected(self):
        # retarget the sibling setter's only call by one byte
        raw = self.data[self._offset(0x538e830):self._offset(0x538e830) + 5]
        rel = struct.unpack_from('<i', raw, 1)[0]
        self._rejects(self._patch(0x538e831, struct.pack('<i', rel + 0x10)))


class ExactClassifyTest(unittest.TestCase):
    def test_classify_requires_exact_inputs(self):
        from unittest import mock
        class FakeInt(int):
            def __rsub__(self, other):
                return 0
        class FakeSet(set):
            def __contains__(self, item):
                return True
        a = struct.pack('<i', 0)
        b = struct.pack('<i', packet.SHIFT)
        def run(*args):
            with mock.patch.object(packet, 'read_va', side_effect=[a, b]), \
                 mock.patch.object(packet, '_ranges', return_value={'.rodata': (0, 0)}):
                return packet.classify(*args)
        for args in [(bytearray(b'x'), 0x1000, 0x2000, 4, set()),
                     (b'x', 4096.0, 0x2000, 4, set()),
                     (b'x', 0x1000, True, 4, set()),
                     (b'x', FakeInt(0x1000), 0x2000, 4, set()),
                     (b'x', 0x1000, 0x2000, 4.0, set()),
                     (b'x', 0x1000, 0x2000, 4, FakeSet())]:
            with self.assertRaises(ValueError):
                run(*args)
        self.assertEqual(run(b'x', 0x1000, 0x2000, 4, set())['field'],
                         [(0, 0, packet.SHIFT)])



import struct
from unittest import mock


class TruncatedInputRegressionTests(unittest.TestCase):
    def _classify(self, *args):
        a4 = struct.pack('<i', 0)
        b4 = struct.pack('<i', packet.SHIFT)
        with mock.patch.object(packet, 'read_va', side_effect=[a4, b4]), \
                mock.patch.object(packet, '_ranges', return_value={'.rodata': (0, 0)}):
            return packet.classify(*args)

    def test_classify_refuses_negative_length_and_aliased_starts(self):
        self.assertEqual(self._classify(b'x', 0x1000, 0x2000, 4, set())['field'], [(0, 0, packet.SHIFT)])
        for args in ((b'x', 0x1000, 0x2000, -4, set()), (b'x', 0x1000, 0x2000, 4, {float(0x3000)}),
                     (b'x', 0x1000, 0x2000, 4, {True})):
            with self.assertRaises(ValueError):
                self._classify(*args)

    def test_classify_refuses_short_reads(self):
        b4 = struct.pack('<i', packet.SHIFT)
        with mock.patch.object(packet, 'read_va', side_effect=[b'\x00\x00', b4]), \
                mock.patch.object(packet, '_ranges', return_value={'.rodata': (0, 0)}):
            with self.assertRaises(ValueError):
                packet.classify(b'x', 0x1000, 0x2000, 4, set())

    def _bind(self, fdes):
        counts = {k: dict(v) for k, v in packet.EXPECTED.items()}

        def fake_classify(data, a0, b0, length, starts):
            name = [k for k, v in packet.PAIRS.items() if v[0] == a0][0]
            return {'field': [(0, 0x7C0, 0x7C0 + packet.SHIFT)] * counts[name]['field'],
                    'same': [(0, 0, 0)] * counts[name]['same'],
                    'pair': [(0, 0x54C9A90, 0x54C9B80)] * counts[name]['pair'],
                    'table': [(0, 0x900000, 0x900100)] * counts[name]['table'],
                    'other': list(packet.DISPATCHER_OTHER) if name == 'dispatcher' else []}

        with mock.patch.object(packet, 'fixed', lambda *a: None), \
                mock.patch.object(packet, 'read_va', lambda d, va, n: b'\xff\x15' + struct.pack('<i', packet.ALLOC_SLOT - va - 6)), \
                mock.patch.object(packet, 'classify', fake_classify), \
                mock.patch.object(packet, 'direct_calls', lambda d, t: [0x538E830] if t == 0x54C9A90 else [0x5399650] if t == 0x54C9B80 else []):
            return packet.bind(b'xx', fdes)

    def _good_fdes(self):
        return ([{'start': a, 'end': a + n} for a, b, n in packet.PAIRS.values()] +
                [{'start': b, 'end': b + n} for a, b, n in packet.PAIRS.values()])

    def test_bind_validates_reached_fde_records(self):
        good = self._good_fdes()
        self.assertEqual(self._bind(good)['shifted_offset_range_a'], ['0x7c0', '0x7c0'])
        # An end on a record that is not a pair endpoint is never read.
        self.assertEqual(self._bind(good + [{'start': 0x600000}])['shifted_offset_range_a'], ['0x7c0', '0x7c0'])
        for bad in ([{'end': 1}] + good,
                    [{'start': 0x54C9A90}] + [f for f in good if f['start'] != 0x54C9A90],
                    [{'start': float(0x54C9A90), 'end': 0x54C9A90 + 0xEB}] + [f for f in good if f['start'] != 0x54C9A90],
                    good + [{'start': 0x54C9A90, 'end': 0x54C9A90 + 0xEB}], None):
            with self.assertRaises(ValueError):
                self._bind(bad)

    def test_respelled_fde_fields_refuse(self):
        # A str-subclass key hash-equal to 'start'/'end' in an
        # fde record supplied that field to bind() through dict
        # lookup. Exact stored keys behave the same, and a
        # non-endpoint record's respelled 'end' stays unread.
        class Resp(str):
            pass

        def respell(record, field):
            record = dict(record)
            record[Resp(field)] = record.pop(field)
            return record

        good = self._good_fdes()
        self.assertEqual(self._bind(good)['shifted_offset_range_a'], ['0x7c0', '0x7c0'])
        with self.assertRaises(ValueError):
            self._bind([respell(good[0], 'start')] + good[1:])
        with self.assertRaises(ValueError):
            self._bind([respell(good[0], 'end')] + good[1:])
        self.assertEqual(self._bind(good + [{'start': 0x600000, Resp('end'): 0x601000}])['shifted_offset_range_a'],
                         ['0x7c0', '0x7c0'])

    def test_render_rejects_fabricated_values(self):
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        for bad in ({'a': b'x'}, {1: 'a'}, {'a': 1.5}, {'a': [{'b': b'x'}]}):
            with self.assertRaises(ValueError):
                packet.render(bad)

    def test_render_allows_bind_tuple_pairs(self):
        self.assertIn(b'"0x1"', packet.render({'p': [('0x1', '0x2')]}))

    def test_fixed_refuses_empty_expectation(self):
        with mock.patch.object(packet, 'read_va', lambda d, va, n: b'\x90' * n):
            with self.assertRaises(ValueError):
                packet.fixed(b'xx', 0x1000, '')



class ExactTypeControls(unittest.TestCase):
    def test_exact_operand_types(self):
        class ResultDict(dict): pass
        class FdesList(list): pass
        for args in ((bytearray(64), []), (bytes(64), FdesList())):
            with self.assertRaises(ValueError):
                packet.bind(*args)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))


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
        self.assertIn(b'"0x1"', packet.render({'p': [('0x1', '0x2')]}))
        cyclic = {}
        cyclic['self'] = cyclic
        with self.assertRaises(ValueError):
            packet.render(cyclic)
        loop = []
        loop.append(loop)
        with self.assertRaises(ValueError):
            packet.render({'a': loop})


class AbciBoxLayoutsSurrogateRenderTest(unittest.TestCase):
    def test_render_refuses_surrogate_text(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 instead of refusing.
        self.assertEqual(packet.render({'a': 'x'}),
                         b'{\n  "a": "x"\n}\n')
        for bad in ({'a': '\ud800'}, {'\ud800': 1}, {'a': ('\udfff',)}):
            with self.assertRaises(ValueError):
                packet.render(bad)

if __name__ == '__main__':
    unittest.main()
