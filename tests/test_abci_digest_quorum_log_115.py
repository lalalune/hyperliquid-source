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


class ExactRecordTests(unittest.TestCase):
    """Malformed evidence records are refused cleanly, never credited or leaked."""

    def setUp(self):
        import freeze_snapshot_115
        self._freeze = freeze_snapshot_115
        self._saved = {n: getattr(packet, n) for n in
                       ('read_va', 'relative_relocations', 'direct_calls')}
        self._saved_freeze_read = freeze_snapshot_115.read_va
        refs = {va: (p, ln, t) for va, p, ln, t in packet.REFERENCES}

        def genuine_bytes(data, va, n):
            if va in packet.FIXED:
                return bytes.fromhex(packet.FIXED[va])[:n].ljust(n, b'\x00')
            if va in refs:
                p, ln, t = refs[va]
                raw = bytearray(ln)
                raw[:len(p)] = p
                raw[len(p):len(p) + 4] = (t - (va + ln)).to_bytes(4, 'little', signed=True)
                return bytes(raw)[:n].ljust(n, b'\x00')
            if va in packet.STRINGS:
                return packet.STRINGS[va][:n].ljust(n, b'\x00')
            return b'\x00' * n

        self._genuine_bytes = genuine_bytes
        packet.read_va = genuine_bytes
        freeze_snapshot_115.read_va = genuine_bytes
        packet.relative_relocations = lambda d: dict(packet.RELOCATIONS)
        calls = {packet.WRITE: [0x5a05c5e, 0x5a0748e], packet.SERIALISE: [0x4e3a15c],
                 packet.RECORD: [0x50e702e]}
        packet.direct_calls = lambda d, t: list(calls[t])
        self.fdes = [{'start': s, 'end': s + 0x1000}
                     for s in (packet.WRAP_A, packet.WRAP_B, packet.BUILDER)]

    def tearDown(self):
        for n, v in self._saved.items():
            setattr(packet, n, v)
        self._freeze.read_va = self._saved_freeze_read

    def test_genuine_bind(self):
        result = packet.bind(b'x' * 64, [dict(f) for f in self.fdes])
        self.assertEqual(result['writes']['calls'],
                         {'0x5a05c5e': '0x5a04e40', '0x5a0748e': '0x5a06600'})
        self.assertEqual(result['engine_value']['abci_digest_quorum_writer'], '+0x280')
        self.assertFalse(result['creation']['flush_byte_set'])

    def test_bind_refuses_inexact_data_and_fdes(self):
        for data, fdes in (('x' * 64, self.fdes), (bytearray(b'x' * 64), self.fdes),
                           (b'x', tuple(self.fdes)), (b'x', ['abc']),
                           (b'x', [{'start': packet.WRAP_A}]),
                           (b'x', [{'start': float(packet.WRAP_A),
                                    'end': packet.WRAP_A + 0x1000}]
                            + [dict(f) for f in self.fdes[1:]]),
                           (b'x', [{'start': packet.WRAP_A,
                                    'end': float(packet.WRAP_A + 0x1000)}]
                            + [dict(f) for f in self.fdes[1:]]),
                           (b'x', [dict(f) for f in self.fdes] + [{'start': 10, 'end': 5}]),
                           (b'x', [dict(f) for f in self.fdes[:2]])):
            with self.assertRaises(ValueError):
                packet.bind(data, fdes)

    def test_bind_refuses_inexact_delegated_records(self):
        packet.relative_relocations = lambda d: {**packet.RELOCATIONS, 0x64e0f98: float(0x1546700)}
        with self.assertRaises(ValueError):
            packet.bind(b'x', self.fdes)
        packet.relative_relocations = lambda d: {**packet.RELOCATIONS, 0x999000: packet.WRITE}
        with self.assertRaises(ValueError):
            packet.bind(b'x', self.fdes)
        packet.relative_relocations = lambda d: {**packet.RELOCATIONS, 0x999000: 0x1546700}
        with self.assertRaises(ValueError):
            packet.bind(b'x', self.fdes)
        packet.relative_relocations = lambda d: list(packet.RELOCATIONS.items())
        with self.assertRaises(ValueError):
            packet.bind(b'x', self.fdes)
        packet.relative_relocations = lambda d: dict(packet.RELOCATIONS)
        packet.read_va = lambda d, va, n: bytearray(self._genuine_bytes(d, va, n))
        self._freeze.read_va = packet.read_va
        with self.assertRaises(ValueError):
            packet.bind(b'x', self.fdes)
        packet.read_va = lambda d, va, n: (
            self._genuine_bytes(d, va, n)[:n - 1] if va == 0x5a6c448 and n > 7
            else self._genuine_bytes(d, va, n))
        self._freeze.read_va = packet.read_va
        with self.assertRaises(ValueError):
            packet.bind(b'x', self.fdes)
        packet.read_va = self._genuine_bytes
        self._freeze.read_va = self._genuine_bytes
        calls = {packet.WRITE: [0x5a05c5e, 0x5a0748e], packet.SERIALISE: [0x4e3a15c],
                 packet.RECORD: [0x50e702e]}
        for record in ([float(v) for v in calls[packet.WRITE]], tuple(calls[packet.WRITE]), 'abc'):
            packet.direct_calls = lambda d, t, r=record: r if t == packet.WRITE else list(calls[t])
            with self.assertRaises(ValueError):
                packet.bind(b'x', self.fdes)

    def test_rip_and_fixed_refuse_inexact_arguments(self):
        va, prefix, length, _ = packet.REFERENCES[0]
        for args in ((float(va), prefix, length), (va, '\x48\x8d\x35', length),
                     (va, prefix, float(length)), (va, prefix, 3),
                     (va, bytearray(prefix), length)):
            with self.assertRaises(ValueError):
                packet.rip_target(b'x', *args)
        with self.assertRaises(ValueError):
            packet.fixed(b'x', va, 'abc')
        with self.assertRaises(ValueError):
            packet.fixed(b'x', float(va), '488d35')

    def test_render_refuses_inexact_json(self):
        for result in ({'a': float('nan')}, {'a': float('inf')}, {'a': -0.0},
                       {1: 'x'}, {'a': b'x'}, {'a': (1, 2)}):
            with self.assertRaises(ValueError):
                packet.render(result)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')

    def test_generate_refuses_non_path(self):
        with self.assertRaises(ValueError):
            packet.generate(binary='/tmp/nope', output=Path('/tmp/out-x'))
        with self.assertRaises(ValueError):
            packet.generate(binary=Path('/tmp/nope'), output='/tmp/out-x')


if __name__ == '__main__':
    unittest.main()
