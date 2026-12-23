"""Node #115 Context value decoders. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
import context_values_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-context-values-115/evidence.json'


class ContextValuesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        cls.result = packet.bind(cls.data)

    def test_value_kinds(self):
        names = {v['name'] for v in self.result['stubs'].values()}
        self.assertEqual(names, {'Round', 'SystemNonce', 'Time'})
        self.assertEqual(self.result['newtype_readers']['0x2f4f140']['relocated_to'], '0x348e980')
        self.assertEqual(self.result['newtype_readers']['0x2f43af0']['relocated_to'], '0x348e980')
        self.assertEqual(self.result['newtype_readers']['0x2f6fa30']['relocated_to'], '0x14b93c0')
        self.assertTrue(self.result['tx_index']['nil'].startswith('None'))
        self.assertFalse(self.result['gates_changed'])

    def test_committed_packet_matches(self):
        self.assertEqual(packet.render(self.result), PACKET.read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(packet.main(['--out', tmp, '--check']), 0)

    def _off(self, data, va):
        sec = next(s for s in sections(data)
                   if s['type'] != 8 and s['address'] <= va < s['address'] + s['size'])
        return sec['offset'] + va - sec['address']

    def _patch(self, data, va, new):
        off = self._off(data, va)
        broken = bytearray(data)
        broken[off:off + len(new)] = new
        return bytes(broken)

    def _bump_rel32(self, data, va, by=1):
        rel = struct.unpack('<i', packet.read_va(data, va, 4))[0]
        return self._patch(data, va, struct.pack('<i', rel + by))

    def _rejects(self, data, why):
        with self.assertRaisesRegex(ValueError, why):
            packet.bind(data)

    def test_context_call_rejected(self):
        self._rejects(self._bump_rel32(self.data, 0x30d22c6), 'branch at 0x30d22c5')

    def test_stub_name_rejected(self):
        self._rejects(self._patch(self.data, 0x7d3b21, b'P'), "not b'Round'")

    def test_stub_length_rejected(self):
        self._rejects(self._patch(self.data, 0x421db68, b'\x0a'), 'length 11')

    def test_ext_name_rejected(self):
        # 'S' of "_ExtStru" inside the movabs immediate of the Round reader
        self._rejects(self._patch(self.data, 0x2f4f152, b'T'), 'no _ExtStruct name check at 0x2f4f148')

    def test_round_slot_rejected(self):
        self._rejects(self._bump_rel32(self.data, 0x2f4f258, -0x10), 'not through slot 0x64e2580')

    def test_time_slot_rejected(self):
        self._rejects(self._bump_rel32(self.data, 0x2f6fb82, -0x10), 'not through slot 0x64dfec0')

    def test_time_store_rejected(self):
        self._rejects(self._patch(self.data, 0x2f6fbac, b'\x08'), 'dword at \\+0xc')

    def test_tx_nil_rejected(self):
        self._rejects(self._patch(self.data, 0x451c5c7, b'\xc2'), 'nil 0xc0')

    def test_tx_some_rejected(self):
        self._rejects(self._patch(self.data, 0x451c5f9, b'\x00'), 'Some: 1 at \\+8')

    def test_relocation_rejected(self):
        rela = next(s for s in sections(self.data) if s['name'] == '.rela.dyn')
        for off in range(rela['offset'], rela['offset'] + rela['size'], 24):
            if struct.unpack_from('<Q', self.data, off)[0] == packet.TIME_SLOT:
                broken = bytearray(self.data)
                struct.pack_into('<q', broken, off + 16, packet.TIME_READER + 0x10)
                self._rejects(bytes(broken), 'slot 0x64dfec0 is not relocated')
                return
        self.fail('no relocation for the Time slot')



class ExactTypeControls(unittest.TestCase):
    def test_read_jump_slot_lea_bind_render_exact(self):
        import struct
        from unittest import mock
        class Va(int):
            pass
        class Op(str):
            pass
        class ResultDict(dict):
            pass
        data = b'\xe8' + struct.pack('<i', 0x200 - 5) + b'\xff\x15' + struct.pack('<i', 0x300 - 11) + b'\x48\x8d\x05' + struct.pack('<i', 0x400 - 18) + b'ab' + b'\x00' * 32
        secs = [{'name': '.text', 'type': 1, 'address': 0, 'offset': 0, 'size': len(data)}]
        with mock.patch.object(packet, 'sections', lambda data: secs):
            self.assertEqual(packet.read_va(data, 0, 1), b'\xe8')
            self.assertEqual(packet.rel_target(data, 0, 5), 0x200)
            packet.jump(data, 0, 'e8', 5, 0x200)
            packet.slot_call(data, 5, 0x300)
            self.assertEqual(packet.slot_calls_in(data, 0, 11, 0x300), [5])
            packet.lea(data, 11, 0x400)
            packet.text(data, 18, b'ab')
            packet.pin(data, 0, 'e8', 'call')
            for fn, args in ((packet.read_va, (bytearray(data), 0, 1)),
                             (packet.read_va, (data, True, 1)),
                             (packet.read_va, (data, 0, Va(1))),
                             (packet.rel_target, (data, 0.0, 5)),
                             (packet.relocation, (bytearray(data), 0x300)),
                             (packet.pin, (data, 0, Op('e8'), 'call')),
                             (packet.jump, (data, 0, Op('e8'), 5, 0x200)),
                             (packet.short_jump, (data, 0, True, 0x200)),
                             (packet.slot_call, (data, 5, Va(0x300))),
                             (packet.slot_calls_in, (data, 0, 11.0, 0x300)),
                             (packet.lea, (bytearray(data), 11, 0x400)),
                             (packet.text, (data, 18, bytearray(b'ab'))),
                             (packet.ext_check, (bytearray(data), 0)),
                             (packet.extents, (bytearray(data),)),
                             (packet.context_calls, (bytearray(data),)),
                             (packet.stubs, (bytearray(data),)),
                             (packet.readers, (bytearray(data),)),
                             (packet.tx_index, (bytearray(data),)),
                             (packet.lea_names, (data, 0.0, 11)),
                             (packet.bind, (bytearray(data),))):
                with self.assertRaisesRegex(ValueError, 'exact'):
                    fn(*args)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaisesRegex(ValueError, 'exact'):
            packet.render(ResultDict(a=1))


class ContextValuesRenderExactTest(unittest.TestCase):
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



class ContextValuesPinnedConstants0445Test(unittest.TestCase):
    def test_pinned_constants_refused_0445(self):
        # CTX_CALLS mutated in place spelled another
        # decoder for a Context field, STUBS rebound
        # spelled another name/reader for a stub,
        # EXT_CHECK rewritten pinned the _ExtStruct
        # marker comparison to other bytes, and a
        # rewritten SHA256 was spelled by bind as the
        # target digest (and gated generate). The
        # tables are plain mutable dicts/lists and the
        # names could be rebound or deleted unchecked.
        names = ('RELATIVE', 'SHA256', 'CTX', 'INT_SLOT',
                 'INT_READER', 'TIME_SLOT', 'TIME_READER',
                 'U64_SLOT', 'U64_READER', 'EXT_CHECK',
                 'CTX_CALLS', 'STUBS', 'READERS',
                 'TIME_OUTER', 'TIME_OUTER_EXT',
                 'TIME_NAME_LEA', 'TIME_LEN',
                 'TIME_INNER_CALL', 'TIME_INNER',
                 'TIME_OUTER_STORES', 'TX', 'TX_PINS',
                 'TX_SLOT_CALL', 'EXTENTS')
        saved = {name: getattr(packet, name) for name in names}
        try:
            for field in names:
                setattr(packet, field, 0)
                try:
                    with self.assertRaisesRegex(
                            ValueError, "not the pinned value"):
                        packet.render({'a': 1})
                finally:
                    setattr(packet, field, saved[field])
            packet.CTX_CALLS[0x30d22c5] = (('round',), 0)
            try:
                with self.assertRaisesRegex(
                        ValueError, "not the pinned value"):
                    packet.bind(b'')
            finally:
                packet.CTX_CALLS[0x30d22c5] = \
                    saved['CTX_CALLS'][0x30d22c5]
            del packet.STUBS
            with self.assertRaisesRegex(
                    ValueError, "not the pinned value"):
                packet.render({'a': 1})
        finally:
            for name, value in saved.items():
                setattr(packet, name, value)
        self.assertEqual(packet.render({'a': 1}),
                         b'{\n  "a": 1\n}\n')


if __name__ == '__main__':
    unittest.main()
