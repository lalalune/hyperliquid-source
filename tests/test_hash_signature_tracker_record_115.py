"""Node #115 hash_signature_tracker default record, sender replace and tag recorder. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
import hash_signature_tracker_record_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-hash-signature-tracker-record-115/evidence.json'


class HashSignatureTrackerRecordTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        cls.result = packet.bind(cls.data)

    def test_findings(self):
        self.assertEqual(self.result['default_height_value']['flag_plus_0x20'], 1)
        self.assertEqual(self.result['sender_insert']['key_bytes'], 20)
        recorder = self.result['recorder']
        self.assertEqual(recorder['slot_calls'], 1047)
        self.assertEqual(recorder['map_references'], 30)
        self.assertEqual(recorder['locations']['0x64bc860'], 'l1/src/abci/hash_signature_tracker.rs:107:28')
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
            packet.bind(data)

    def test_default_flag_rejected(self):
        # mov byte [rsp+0x28], 1 -> 0
        self._rejects(self._patch(0x4da621d + 4, b'\x00'))

    def test_twin_default_flag_rejected(self):
        self._rejects(self._patch(0x4da4bbd + 4, b'\x00'))

    def test_sender_key_length_rejected(self):
        # memcmp length 0x14 -> 0x20
        self._rejects(self._patch(0x4dd5372 + 1, b'\x20'))

    def test_sender_replace_rejected(self):
        # mov [r13+0x40], rcx -> mov [r13+0x48], rcx
        self._rejects(self._patch(0x4dd5447 + 3, b'\x48'))

    def test_sender_tag_rejected(self):
        # mov ecx, 1 -> 0
        self._rejects(self._patch(0x4dd544b + 1, b'\x00'))

    def test_recorder_tag_rejected(self):
        # mov edi, 10 -> 12
        self._rejects(self._patch(0x5afaa83 + 1, b'\x0c'))

    def test_location_line_rejected(self):
        # Location line 107 -> 108
        self._rejects(self._patch(0x64bc860 + 0x10, struct.pack('<I', 108)))

    def test_map_target_rejected(self):
        # lea rsi, [MAP] -> [MAP+0x10]
        raw = packet.read_va(self.data, 0x4524e91, 7)
        disp = struct.unpack_from('<i', raw, 3)[0] + 0x10
        self._rejects(self._patch(0x4524e91 + 3, struct.pack('<i', disp)))



class ExactTypeControls(unittest.TestCase):
    def test_slot_map_bind_render_exact(self):
        import struct
        from unittest import mock
        class Slot(int):
            pass
        class ResultDict(dict):
            pass
        code = (b'\xff\x15' + struct.pack('<i', 0x200 - 6) + b'\x90' * 10
                + b'\x48\x8d\x05' + struct.pack('<i', packet.MAP - 23) + b'\x90' * 10)
        data = code + b'\x00' * 100
        with mock.patch.object(packet, 'text', lambda data: (0, data)):
            self.assertEqual(packet.slot_calls(data, 0x200), [0])
            self.assertEqual(packet.map_references(data), [16])
            for fn, args in ((packet.slot_calls, (bytearray(data), 0x200)),
                             (packet.slot_calls, (data, float(0x200))),
                             (packet.slot_calls, (data, Slot(0x200))),
                             (packet.map_references, (bytearray(data),))):
                with self.assertRaises(ValueError):
                    fn(*args)
        with self.assertRaises(ValueError):
            packet.bind(bytearray(data))
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))

    def test_slot_calls_qword_width(self):
        import struct
        from unittest import mock
        code = b'\xff\x15' + struct.pack('<i', 0x200 - 6) + b'\x90' * 10
        data = code + b'\x00' * 100
        with mock.patch.object(packet, 'text', lambda data: (0, data)):
            self.assertEqual(packet.slot_calls(data, 0x200), [0])
            # The widest genuine qword slot simply has no calls.
            self.assertEqual(packet.slot_calls(data, (1 << 64) - 1), [])
            # Wider/negative spellings of a slot address are not
            # qword addresses and must not census as "no calls".
            for slot in (0x200 + (1 << 64), 0x200 - (1 << 64), -1, 1 << 64):
                with self.assertRaisesRegex(ValueError, 'qword'):
                    packet.slot_calls(data, slot)


class HashSignatureTrackerRecordRenderExactTest(unittest.TestCase):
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



class DeletedModuleFieldTests(unittest.TestCase):
    def test_deleted_module_fields_refused(self):
        cases = [('re', lambda: packet.slot_calls(b'', 0)), ('MAP', lambda: packet.map_references(b'')), ('FIXED', lambda: packet.bind(b'')), ('json', lambda: packet.render({}))]
        for field, call in cases:
            saved = getattr(packet, field)
            delattr(packet, field)
            try:
                with self.assertRaisesRegex(ValueError, 'missing field'):
                    call()
            finally:
                setattr(packet, field, saved)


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
            'hash_signature_tracker_record_115_alias_subject',
            root_dir / 'tools' / 'hash_signature_tracker_record_115.py')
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
