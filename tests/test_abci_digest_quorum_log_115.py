"""Node #115 abci_digest_quorum line writer and its record. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import abci_digest_quorum_log_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-digest-quorum-log-115/evidence.json'


class AbciDigestQuorumLogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_bindings(self):
        self.assertEqual(self.result['writes']['calls'], {'0x5a05c5e': '0x5a04e40', '0x5a0748e': '0x5a06600'})
        self.assertEqual(self.result['engine_value']['abci_digest_quorum_writer'], '+0x280')
        self.assertEqual(self.result['engine_value']['abci_hashes_writer'], '+0x330')
        self.assertFalse(self.result['creation']['flush_byte_set'])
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

    def test_writer_name_rejected(self):
        # abci_digest_quorum -> abci_digest_quorUm
        self._rejects(self._patch(0x93a6d8 + 15, b'U'))

    def test_engine_offset_rejected(self):
        # lea rbx, [r12+0x280] -> [r12+0x330] in wrapper A
        self._rejects(self._patch(0x5a05c14 + 4, b'\x30\x03'))

    def test_record_height_slot_rejected(self):
        # mov [rsp+0x30], rax -> [rsp+0x28] (height no longer at record +0x20)
        self._rejects(self._patch(0x5a05c50 + 4, b'\x28'))

    def test_quorum_digest_offset_rejected(self):
        # movdqu xmm0, [r13+0x48] -> [r13+0x40] in wrapper B
        self._rejects(self._patch(0x5a07474 + 5, b'\x40'))

    def test_field_name_rejected(self):
        # "height" -> "heighT"
        self._rejects(self._patch(0x924ed9 + 5, b'T'))

    def test_hex_length_rejected(self):
        # mov ecx, 0x20 -> 0x14 (a 20-byte value)
        self._rejects(self._patch(0x5073bee + 1, b'\x14'))

    def test_flush_store_rejected(self):
        # plant a mov byte [rsp+0xaa], 1 shape between the conversions and the copies
        self._rejects(self._patch(0x5a6c4c4, b'\xc6\x84\x24\xaa\x00\x00\x00\x01'))

    def test_writer_slot_rejected(self):
        # retarget the daily constructor call for abci_digest_quorum
        self._rejects(self._patch(0x5a6c42c + 2, b'\x00\x00\x00\x00'))



class ExactTypeControls(unittest.TestCase):
    def test_bind_and_render_require_exact_types(self):
        from unittest import mock
        class ResultDict(dict):
            pass
        refs = {va: target for va, prefix, length, target in packet.REFERENCES}
        calls = {packet.WRITE: [0x5a05c5e, 0x5a0748e],
                 packet.SERIALISE: [0x4e3a15c], packet.RECORD: [0x50e702e]}
        frames = {0x5a05c5e: packet.WRAP_A, 0x5a0748e: packet.WRAP_B,
                  0x5a6c42c: packet.BUILDER}
        with mock.patch.object(packet, 'fixed', lambda *a: None), \
                mock.patch.object(packet, 'rip_target', lambda data, va, prefix, length: refs[va]), \
                mock.patch.object(packet, 'relative_relocations', lambda data: dict(packet.RELOCATIONS)), \
                mock.patch.object(packet, 'read_va',
                                  lambda data, va, n: packet.STRINGS.get(va, b'\x00' * n)), \
                mock.patch.object(packet, 'direct_calls', lambda data, target: calls[target]), \
                mock.patch.object(packet, 'frame', lambda fdes, va: frames[va]):
            result = packet.bind(b'xx', [])
            self.assertEqual(result['writes']['calls'],
                             {'0x5a05c5e': hex(packet.WRAP_A), '0x5a0748e': hex(packet.WRAP_B)})
            with self.assertRaises(ValueError):
                packet.bind(bytearray(b'xx'), [])
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))


from unittest import mock


class TruncatedInputRegressionTests(unittest.TestCase):
    def _bind(self, fdes):
        refs = {va: t for va, p, l, t in packet.REFERENCES}
        calls = {packet.WRITE: [0x5A05C5E, 0x5A0748E], packet.SERIALISE: [0x4E3A15C], packet.RECORD: [0x50E702E]}
        with mock.patch.object(packet, 'fixed', lambda *a: None), \
                mock.patch.object(packet, 'rip_target', lambda d, va, p, l: refs[va]), \
                mock.patch.object(packet, 'relative_relocations', lambda d: dict(packet.RELOCATIONS)), \
                mock.patch.object(packet, 'read_va', lambda d, va, n: packet.STRINGS.get(va, b'\x00' * n)), \
                mock.patch.object(packet, 'direct_calls', lambda d, t: calls[t]):
            return packet.bind(b'xx', fdes)

    def test_bind_validates_reached_fde_records(self):
        good = [{'start': packet.WRAP_A, 'end': packet.WRAP_A + 0x2000},
                {'start': packet.WRAP_B, 'end': packet.WRAP_B + 0x2000},
                {'start': packet.BUILDER, 'end': packet.BUILDER + 0x1000}]
        self.assertEqual(self._bind(good)['writes']['calls'], {'0x5a05c5e': '0x5a04e40', '0x5a0748e': '0x5a06600'})
        self.assertEqual(self._bind(good + [{'start': 0x9000000}])['writes']['calls'],
                         {'0x5a05c5e': '0x5a04e40', '0x5a0748e': '0x5a06600'})
        for bad in ([{'end': 1}] + good,
                    [{'start': float(packet.WRAP_A), 'end': packet.WRAP_A + 0x2000}] + [f for f in good if f['start'] != packet.WRAP_A],
                    None):
            with self.assertRaises(ValueError):
                self._bind(bad)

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

        good = [{'start': packet.WRAP_A, 'end': packet.WRAP_A + 0x2000},
                {'start': packet.WRAP_B, 'end': packet.WRAP_B + 0x2000},
                {'start': packet.BUILDER, 'end': packet.BUILDER + 0x1000}]
        self.assertEqual(self._bind(good)['writes']['calls'], {'0x5a05c5e': '0x5a04e40', '0x5a0748e': '0x5a06600'})
        with self.assertRaises(ValueError):
            self._bind([respell(good[0], 'start')] + good[1:])
        with self.assertRaises(ValueError):
            self._bind([good[0], respell(good[1], 'end')] + good[2:])

    def test_render_rejects_fabricated_values(self):
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        for bad in ({'a': b'x'}, {1: 'a'}, {'a': 1.5}, {'a': [{'b': b'x'}]}):
            with self.assertRaises(ValueError):
                packet.render(bad)


class AbciDigestQuorumLogRenderCycleTest(unittest.TestCase):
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


class AbciDigestQuorumLogSurrogateRenderTest(unittest.TestCase):
    def test_render_refuses_surrogate_text(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 instead of refusing.
        self.assertEqual(packet.render({'a': 'x'}),
                         b'{\n  "a": "x"\n}\n')
        for bad in ({'a': '\ud800'}, {'\ud800': 1}, {'a': {'b': '\udfff'}}):
            with self.assertRaises(ValueError):
                packet.render(bad)


if __name__ == '__main__':
    unittest.main()
