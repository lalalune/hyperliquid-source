"""Node #115 Exchange field `msc` type and field names. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import exchange_msc_fields_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-exchange-msc-fields-115/evidence.json'


class ExchangeMscFieldsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_fields(self):
        self.assertEqual([f['name'] for f in self.result['fields']],
                         ['uta', 'mou', 'sgd', 'sog', 'tde', 'tce', 'i', 'mtpt', 'pmc', 'sre', 'vpv', 'aci'])
        self.assertEqual(self.result['type']['expecting'], 'struct ExchangeMisc with 12 elements')
        self.assertEqual(self.result['field_i']['box_layout_a'], {'+0x39a8': 'i u64', '+0x39b0': 'i byte'})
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

    def test_expecting_string_rejected(self):
        # "12 elements" -> "13 elements"
        self._rejects(self._patch(0x90f523 + 21, b'3'))

    def test_field_name_rejected(self):
        # field 6 name 'i' -> 'j'
        self._rejects(self._patch(0x90e933, b'j'))

    def test_name_length_rejected(self):
        # field 7 name length 4 -> 5
        self._rejects(self._patch(0x491017a + 17, b'\x05'))

    def test_jump_table_rejected(self):
        # jump table entry 6 retargeted
        self._rejects(self._patch(0x825408 + 4 * 6, b'\x00'))

    def test_none_byte_rejected(self):
        # nil -> byte 2 becomes 3
        self._rejects(self._patch(0x47923c3 + 3, b'\x03'))

    def test_output_offset_rejected(self):
        # mov [rsp+0x388], rsi -> [rsp+0x380]
        self._rejects(self._patch(0x490f290 + 4, b'\x80'))

    def test_unset_default_rejected(self):
        # mov edx, 2 -> mov edx, 1
        self._rejects(self._patch(0x490f0bd + 1, b'\x01'))

    def test_copy_size_rejected(self):
        # 0xf8-byte copy -> 0xf0
        self._rejects(self._patch(0x490f342 + 1, b'\xf0'))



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
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        from pathlib import Path as _P
        class _SubPath(_P):
            pass
        for fn, args, kw in ((packet.bind, (Blob(b'x'), []), {}),
                         (packet.bind, (bytearray(b'x'), []), {}),
                         (packet.bind, (b'x', Keys([])), {}),
                         (packet.render, (Map({'a': 1}),), {}),
                         (packet.generate, (_SubPath('x'),), {}),
                         (packet.generate, (), {'output': _SubPath('y')})):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args, **kw)

    def test_render_refuses_inexact_evidence(self):
        class Text(str):
            pass
        class Map(dict):
            pass
        class LyingMeta(type):
            def __eq__(cls, other):
                return True
        class SneakyInt(int, metaclass=LyingMeta):
            pass
        class Lying(metaclass=LyingMeta):
            pass
        for bad in ({1: 'x'}, {Text('a'): 1}, {'a': (1, 2)},
                    {'a': SneakyInt(1)}, {'a': Lying()},
                    {'a': 1.5}, {'a': float('nan')}, {'a': b'x'},
                    {'a': Text('x')}, {'a': Map(b=1)},
                    {'a': [{'b': 2.5}]}, {'a': '\ud800'}):
            with self.assertRaisesRegex(ValueError, 'render requires'):
                packet.render(bad)
        self.assertEqual(packet.render({'a': [1, True, None, 'x']}),
                         b'{\n  "a": [\n    1,\n    true,\n    null,\n    "x"\n  ]\n}\n')


class ExchangeMscFieldsRenderCycleTest(unittest.TestCase):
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



def _pinned_constants_refused_1115():
    # FIXED rebound checked substituted instruction bytes or none,
    # FIELDS/JUMP_TABLE rebound attested other field cases,
    # visitor/decoder/deserializer addresses rebound reported other
    # sites, EXPECTING_STR/REFERENCES rebound compared substituted
    # witnesses, SHA256/RELATIVE rebound moved the identity gate; any
    # name deleted crashed raw. The names could be rebound or deleted
    # unchecked.
    import exchange_msc_fields_115 as mod
    names = ('RELATIVE', 'SHA256', 'EXCHANGE_VISITOR', 'ELEMENT_DECODE',
             'MSC_DESER', 'FIELD_DECODER_I', 'EXPECTING_RECORD',
             'EXPECTING_STR', 'IDENT_SLOT', 'JUMP_TABLE', 'MSC_BOX_A',
             'FIELDS', 'FIXED', 'REFERENCES')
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
        mod.FIXED = {}
        try:
            refused()
        finally:
            mod.FIXED = saved['FIXED']
        del mod.SHA256
        try:
            refused()
        finally:
            mod.SHA256 = saved['SHA256']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert len(mod.FIELDS) == 12
    assert mod.FIELDS[6][0] == 6 and mod.FIELDS[6][6] == 1
    assert mod.EXPECTING_STR[1] == b'struct ExchangeMisc with 12 elements'
    assert mod.JUMP_TABLE == 0x825408
    assert mod.MSC_BOX_A == 0x3908
    assert mod.EXCHANGE_VISITOR == 0x49da420


class PinnedConstantsRefused1115(unittest.TestCase):
    def test_pinned_constants_refused_1115(self):
        _pinned_constants_refused_1115()

if __name__ == '__main__':
    unittest.main()
