"""Node #115 framers in 0x25ebdb0..0x25f7350 and their writer names. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import framer_writer_names_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-framer-writer-names-115/evidence.json'


class FramerWriterNamesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_census(self):
        self.assertEqual(self.result['counts'], {'framers': 30, 'time_writer': 28, 'bare': 2, 'tied': 2})
        tied = {r['framer']: r['writer'] for r in self.result['framers'] if r['writer'] != 'untied'}
        self.assertEqual(tied, {'0x25f19b0': 'abci_hashes', '0x25f4be0': 'abci_digest_quorum'})
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_twins_and_edges(self):
        self.assertEqual([t['differing_fields'] for t in self.result['twins']], [11, 11, 9, 7, 10, 3])
        self.assertEqual(self.result['tied_edges']['0x25f19b0'],
                         {'wrapper': '0x2d4ca40', 'call': '0x2bb38e9', 'in': '0x2bb37c0'})
        self.assertEqual(sorted(self.result['wrapper_caller_clusters']['0x2accee0']['framers'])[0], '0x25ecc10')

    def test_committed_packet_matches(self):
        self.assertEqual(packet.render(self.result), PACKET.read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(packet.main(['--out', tmp, '--check']), 0)

    def _patch(self, va, new):
        broken = bytearray(self.data)
        sec = next(s for s in sections(self.data) if s['type'] != 8 and s['address'] <= va < s['address'] + s['size'])
        off = sec['offset'] + va - sec['address']
        broken[off:off + len(new)] = new
        return bytes(broken)

    def _rejects(self, data):
        with self.assertRaises(ValueError):
            packet.bind(data, self.fdes)

    def test_field_name_rejected(self):
        # exchange_abci_hash -> exchange_abci_hasH in the catch-up string copy
        self._rejects(self._patch(0x5ff773 + 17, b'H'))

    def test_d_field_rejected(self):
        # the one-byte field name d -> e
        self._rejects(self._patch(0x5fec4d, b'e'))

    def test_framer_body_rejected(self):
        # a non-displacement byte inside the abci_hashes framer twin
        self._rejects(self._patch(0x25f19b0, b'\x90'))

    def test_serializer_body_rejected(self):
        self._rejects(self._patch(0x28b5780, b'\x90'))

    def test_wrapper_body_rejected(self):
        self._rejects(self._patch(0x2d4ca40, b'\x90'))

    def test_caller_window_rejected(self):
        # mov rdi, [rsp+0x18] -> [rsp+0x20] before the wrapper call
        self._rejects(self._patch(0x2bb38e4 + 4, b'\x20'))

    def test_caller_edge_rejected(self):
        # retarget the call at 0x2bb38e9 by one byte
        raw = packet.read_va(self.data, 0x2bb38ea, 1)
        self._rejects(self._patch(0x2bb38ea, bytes([(raw[0] + 1) & 0xff])))

    def test_time_writer_census_rejected(self):
        # break one framer's call to the time writer 0x2506050 (call at 0x25ebe18)
        raw = packet.read_va(self.data, 0x25ebe19, 1)
        self._rejects(self._patch(0x25ebe19, bytes([(raw[0] + 1) & 0xff])))



class ExactTypeControls(unittest.TestCase):
    def test_index_frames_callees_twin_string_bind_render_exact(self):
        import struct
        from unittest import mock
        class Va(int):
            pass
        class Fdes(list):
            pass
        class ResultDict(dict):
            pass
        data = b'\xe8' + struct.pack('<i', 0x200 - 5) + b'\x90' * 11 + b'abcdefgh\x00' + b'\x00' * 16
        frame = lambda va: (0, 16) if va < 0x200 else (0x200, 0x210)
        with mock.patch.object(packet, 'text', lambda data: (0, data)), \
             mock.patch.object(packet, 'read_va', lambda data, va, size: data[va:va + size]):
            self.assertEqual(packet.call_index(data), {0x200: [0]})
            self.assertEqual(packet.frames([{'start': 0, 'end': 16}])(5), (0, 16))
            self.assertEqual(packet.callees(data, frame, 0), [0x200])
            self.assertEqual(packet.field_at(data, 1), (1, 'call'))
            self.assertEqual(packet.twin(data, frame, 0, 0, 5)['differing_fields'], 0)
            self.assertEqual(packet.printable(data, 16), 'abcdefgh')
            for fn, args in ((packet.call_index, (bytearray(data),)),
                             (packet.frames, (Fdes([{'start': 0, 'end': 16}]),)),
                             (packet.frames, (( {'start': 0, 'end': 16},),)),
                             (packet.callees, (bytearray(data), frame, 0)),
                             (packet.callees, (data, frame, Va(0))),
                             (packet.field_at, (bytearray(data), 1)),
                             (packet.field_at, (data, True)),
                             (packet.twin, (bytearray(data), frame, 0, 0, 5)),
                             (packet.twin, (data, frame, 0, 0, 5.0)),
                             (packet.printable, (data, Va(16))),
                             (packet.printable, (data, 16, 24.0)),
                             (packet.first_string, (bytearray(data), frame, 0)),
                             (packet.first_string, (data, frame, 0, Va(8))),
                             (packet.bind, (bytearray(data), [])),
                             (packet.bind, (data, Fdes()))):
                with self.assertRaisesRegex(ValueError, 'exact'):
                    fn(*args)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaisesRegex(ValueError, 'exact'):
            packet.render(ResultDict(a=1))

    def test_qword_bounds_and_positive_counts(self):
        import struct
        from unittest import mock
        class Entry(dict):
            pass
        data = b'\x48\x8d\x05' + struct.pack('<i', 0) + b'\x00' * 9
        frame = packet.frames([{'start': 0, 'end': 16}])
        self.assertEqual(frame(5), (0, 16))
        with mock.patch.object(packet, 'read_va',
                               lambda data, va, size: data[va:va + size]):
            self.assertIsNone(packet.first_string(data, frame, 0, 8))
            for fn, args in (
                    (packet.frames, ([Entry(start=0, end=16)],)),
                    (packet.frames, ([{'start': True, 'end': 16}],)),
                    (packet.frames, ([{'start': 0, 'end': 16.0}],)),
                    (packet.frames, ([{'start': 16, 'end': 16}],)),
                    (packet.frames, ([{'start': -1, 'end': 16}],)),
                    (packet.frames, ([{'start': 0, 'end': (1 << 64) + 1}],)),
                    (packet.frames, ([{'start': 0}],)),
                    (frame, (True,)),
                    (frame, (-1,)),
                    (frame, (1 << 64,)),
                    (packet.callees, (data, frame, -1)),
                    (packet.field_at, (data, -1)),
                    (packet.field_at, (data, len(data))),
                    (packet.twin, (data, frame, 1 << 64, 0, 5)),
                    (packet.twin, (data, frame, 0, 0, 0)),
                    (packet.printable, (data, -1)),
                    (packet.printable, (data, 0, 0)),
                    (packet.first_string, (data, frame, 0, 0)),
                    (packet.first_string, (data, frame, 0, -1))):
                with self.assertRaisesRegex(ValueError, 'exact'):
                    fn(*args)



class ExactTypeControls_pr13367(unittest.TestCase):
    def test_index_frames_callees_twin_string_bind_render_exact(self):
        import struct
        from unittest import mock
        class Va(int):
            pass
        class Fdes(list):
            pass
        class ResultDict(dict):
            pass
        data = b'\xe8' + struct.pack('<i', 0x200 - 5) + b'\x90' * 11 + b'abcdefgh\x00' + b'\x00' * 16
        frame = lambda va: (0, 16) if va < 0x200 else (0x200, 0x210)
        with mock.patch.object(packet, 'text', lambda data: (0, data)), \
             mock.patch.object(packet, 'read_va', lambda data, va, size: data[va:va + size]):
            self.assertEqual(packet.call_index(data), {0x200: [0]})
            self.assertEqual(packet.frames([{'start': 0, 'end': 16}])(5), (0, 16))
            self.assertEqual(packet.callees(data, frame, 0), [0x200])
            self.assertEqual(packet.field_at(data, 1), (1, 'call'))
            self.assertEqual(packet.twin(data, frame, 0, 0, 5)['differing_fields'], 0)
            self.assertEqual(packet.printable(data, 16), 'abcdefgh')
            for fn, args in ((packet.call_index, (bytearray(data),)),
                             (packet.frames, (Fdes([{'start': 0, 'end': 16}]),)),
                             (packet.frames, (( {'start': 0, 'end': 16},),)),
                             (packet.callees, (bytearray(data), frame, 0)),
                             (packet.callees, (data, frame, Va(0))),
                             (packet.field_at, (bytearray(data), 1)),
                             (packet.field_at, (data, True)),
                             (packet.twin, (bytearray(data), frame, 0, 0, 5)),
                             (packet.twin, (data, frame, 0, 0, 5.0)),
                             (packet.printable, (data, Va(16))),
                             (packet.printable, (data, 16, 24.0)),
                             (packet.first_string, (bytearray(data), frame, 0)),
                             (packet.first_string, (data, frame, 0, Va(8))),
                             (packet.bind, (bytearray(data), [])),
                             (packet.bind, (data, Fdes()))):
                with self.assertRaisesRegex(ValueError, 'exact'):
                    fn(*args)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaisesRegex(ValueError, 'exact'):
            packet.render(ResultDict(a=1))


class FramerWriterNamesRenderExactTest(unittest.TestCase):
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


class FrameEntryExactTypeControls(unittest.TestCase):
    def test_frames_entries_and_va_exact(self):
        class EntryDict(dict):
            pass
        self.assertEqual(packet.frames([{'start': 0, 'end': 16}])(5), (0, 16))
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        for fdes in ([EntryDict(start=0, end=16)],
                     [{'start': True, 'end': 16}],
                     [{'start': 0, 'end': True}]):
            with self.assertRaisesRegex(ValueError, 'exact'):
                packet.frames(fdes)
        with self.assertRaisesRegex(ValueError, 'exact'):
            packet.frames([{'start': 0, 'end': 16}])(True)



class OutputAliasTests(unittest.TestCase):
    def test_report_name_aliased_to_binary_refuses(self):
        # A report name hardlinked/symlinked to the pinned
        # binary (or the binary filed under a report name)
        # would be truncated by the report write. Refusal
        # lands before mkdir or any output write, and the
        # binary bytes stay untouched.
        import importlib.util
        import os
        import sys
        import tempfile
        from pathlib import Path
        root_dir = Path(__file__).resolve().parents[1]
        sys.path[:0] = [str(root_dir), str(root_dir / 'tools')]
        spec = importlib.util.spec_from_file_location(
            'framer_writer_names_115_alias_subject',
            root_dir / 'tools' / 'framer_writer_names_115.py')
        subject = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(subject)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'hl-node'
            binary.write_bytes(b'pinned-binary')
            for kind in ('hardlink', 'symlink'):
                output = root / ('out-' + kind)
                output.mkdir()
                if kind == 'hardlink':
                    os.link(binary, output / 'evidence.json')
                else:
                    os.symlink(binary, output / 'evidence.json')
                with self.assertRaisesRegex(
                        ValueError, 'overwrite the pinned binary'):
                    subject.generate(binary, output)
                self.assertEqual(binary.read_bytes(),
                                 b'pinned-binary')
            plain = root / 'plain'
            subject._refuse_output_alias(
                binary, plain, ('evidence.json',))
            self.assertFalse(plain.exists())


if __name__ == '__main__':
    unittest.main()
