"""Node #115 ExchangeMisc field offsets and field `i` stop byte. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import exchange_misc_offsets_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-exchange-misc-offsets-115/evidence.json'


class ExchangeMiscOffsetsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_field_table(self):
        got = {f['name']: (f['struct_offset'], f['box_offset_A']) for f in self.result['fields']}
        self.assertEqual(got['i'], ('0xa0', '0x39a8'))
        self.assertEqual(got['sgd'], ('0x0', '0x3908'))
        self.assertEqual(got['mou'], ('0x10', '0x3918'))
        self.assertEqual(got['tce'], ('0xf5', '0x39fd'))
        self.assertEqual(len(got), 12)
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_panic_polarity(self):
        rules = [s['arms_on'] for s in self.result['panic_sites']]
        self.assertEqual(rules.count('byte & 1 != 0'), 3)
        self.assertEqual(rules.count('byte == 0'), 3)
        for s in self.result['panic_sites']:
            self.assertFalse(s['arms_for_byte']['2'])

    def test_committed_packet_matches(self):
        self.assertEqual(packet.render(self.result), PACKET.read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(packet.main(['--out', tmp, '--check']), 0)

    def _patch(self, va, new):
        broken = bytearray(self.data)
        sec = next(s for s in sections(self.data)
                   if s['type'] != 8 and s['address'] <= va < s['address'] + s['size'])
        off = sec['offset'] + va - sec['address']
        broken[off:off + len(new)] = new
        return bytes(broken)

    def _rejects(self, data):
        with self.assertRaises(ValueError):
            packet.bind(data, self.fdes)

    def test_jump_table_rejected(self):
        # field 6 (i) case entry +1
        off = packet.JUMP_TABLE + 4 * 6
        raw = bytearray(packet.read_va(self.data, off, 4))
        raw[0] = (raw[0] + 1) & 0xff
        self._rejects(self._patch(off, bytes(raw)))

    def test_i_decoder_call_rejected(self):
        # call 47922c0 -> call 47922c1
        self._rejects(self._patch(0x490e0e9 + 1, b'\xd3'))

    def test_output_store_rejected(self):
        # mov [rsp+0x388],rsi -> [rsp+0x389]
        self._rejects(self._patch(0x490f290 + 4, b'\x89'))

    def test_copy_size_rejected(self):
        # mov edx,0xf8 -> 0xf0
        self._rejects(self._patch(0x490f342 + 1, b'\xf0'))

    def test_nil_byte_rejected(self):
        # nil writes 2 -> 3
        self._rejects(self._patch(0x47923c3 + 3, b'\x03'))

    def test_begin_test_rejected(self):
        # test byte [r13+0x39b0],1 -> ,2
        self._rejects(self._patch(0x5483903 + 7, b'\x02'))

    def test_builder_cmp_rejected(self):
        # cmp byte [r12+0x39b0],0 -> ,1
        self._rejects(self._patch(0x548bfc9 + 8, b'\x01'))

    def test_field_name_rejected(self):
        # 'uta' -> 'vta'
        self._rejects(self._patch(packet.NAMES[0], b'v'))



class ExactTypeControls(unittest.TestCase):
    def test_exact_operands(self):
        class Va(int):
            pass
        class Keys(list):
            pass
        class Text(str):
            pass
        class Got(tuple):
            pass
        class Map(dict):
            pass
        class Blob(bytes):
            pass
        class Real(float):
            pass
        class Frozen(frozenset):
            pass
        data = packet.TARGET.read_bytes()
        for idx, site in packet.CASE_CALLS.items():
            self.assertEqual(packet.call_target(data, site), packet.FIELDS[idx][2])
        site, slot = packet.MTPT_SLOT_CALL
        self.assertEqual(packet.slot_target(data, site), slot)
        self.assertTrue(packet.arm('byte & 1 != 0', 3))
        self.assertTrue(packet.arm('byte == 0', 0))
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        from pathlib import Path as _P
        class _SubPath(type(_P())):
            pass
        for fn, args, kw in ((packet.call_target, (Blob(b'\xe8\x00\x00\x00\x00'), 0), {}),
                         (packet.call_target, (b'\xe8\x00\x00\x00\x00', Va(0)), {}),
                         (packet.slot_target, (Blob(b'\xff\x15\x00\x00\x00\x00'), 0), {}),
                         (packet.slot_target, (b'\xff\x15\x00\x00\x00\x00', True), {}),
                         (packet.arm, (Text('byte & 1 != 0'), 3), {}),
                         (packet.arm, ('byte & 1 != 0', True), {}),
                         (packet.arm, ('byte & 1 != 0', Va(3)), {}),
                         (packet.bind, (Blob(b'x'), []), {}),
                         (packet.bind, (bytearray(b'x'), []), {}),
                         (packet.render, (Map({'a': 1}),), {}),
                         (packet.generate, (_SubPath('x'),), {}),
                         (packet.generate, (), {'output': _SubPath('y')})):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args, **kw)
        # Unknown rules must not fall through to byte == 0, and the
        # stop field is a native byte: 256 is not byte 0.
        for args in (('typo', 0), ('', 0), ('byte & 1 == 0', 0),
                     ('byte == 0', 256), ('byte == 0', -1),
                     ('byte & 1 != 0', 257)):
            with self.assertRaisesRegex(ValueError, 'exact'):
                packet.arm(*args)
        self.assertFalse(packet.arm('byte == 0', 255))
        self.assertTrue(packet.arm('byte & 1 != 0', 255))


class ExchangeMiscOffsetsRenderExactTest(unittest.TestCase):
    def test_render_requires_exact_nested_evidence(self):
        # Only the top-level dict was exact-checked: fabricated
        # nested values rendered as if they were bind evidence.
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        shared = {'x': 1}
        self.assertEqual(
            packet.render({'a': shared, 'b': shared}),
            b'{\n  "a": {\n    "x": 1\n  },\n  "b": {\n    "x": 1\n  }\n}\n')
        for bad in ({'a': 1.5}, {'a': (1,)}, {1: 'a'},
                    {'a': b'x'}, {'a': float('nan')}):
            with self.assertRaises(ValueError):
                packet.render(bad)
        cyclic = {}
        cyclic['self'] = cyclic
        with self.assertRaises(ValueError):
            packet.render(cyclic)
        loop = []
        loop.append(loop)
        with self.assertRaises(ValueError):
            packet.render({'a': loop})



def _pinned_constants_refused_1045():
    # FIXED rebound checked substituted instruction bytes or none,
    # FIELDS/CASE_CALLS/JUMP_TABLE rebound attested other field cases,
    # name witnesses rebound compared substituted rodata, output
    # stores/panic sites rebound reported other offsets, SHA256/RELATIVE
    # rebound moved the identity gate; any name deleted crashed raw. The
    # names could be rebound or deleted unchecked.
    import exchange_misc_offsets_115 as mod
    names = ('RELATIVE', 'SHA256', 'VISITOR', 'I_DECODER', 'JUMP_TABLE',
             'NAMES', 'STRUCT_NAME', 'BUCKET_GUARD', 'FIELDS',
             'UNKNOWN_CASE', 'FIXED', 'CASE_CALLS', 'MTPT_SLOT_CALL',
             'OUTPUT_BASE', 'OUTPUT_COPY', 'OUTPUT_STORES', 'PANIC_SITES')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.bind(b'', [])
        except ValueError as exc:
            assert 'not the pinned value' in str(exc), exc
        else:
            raise AssertionError('tampered constant accepted')
    try:
        for field in names:
            setattr(mod, field, object())
            try:
                refused()
            finally:
                setattr(mod, field, saved[field])
        mod.FIELDS = {}
        try:
            refused()
        finally:
            mod.FIELDS = saved['FIELDS']
        del mod.SHA256
        try:
            refused()
        finally:
            mod.SHA256 = saved['SHA256']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.arm('byte & 1 != 0', 3) is True
    assert mod.arm('byte == 0', 0) is True
    assert mod.VISITOR == 76601776
    assert mod.OUTPUT_BASE == 744
    assert mod.NAMES[1] == b'utamousgdsogtdetcepmcsrevpvaci'
    assert len(mod.FIELDS) == 12
    assert mod.CASE_CALLS[0] == 76602489


class PinnedConstantsRefused1045(unittest.TestCase):
    def test_pinned_constants_refused_1045(self):
        _pinned_constants_refused_1045()

if __name__ == '__main__':
    unittest.main()
