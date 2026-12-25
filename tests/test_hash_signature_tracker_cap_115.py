"""Node #115 hash_signature_tracker cap, signer replace and 10/11 tag. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import hash_signature_tracker_cap_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-hash-signature-tracker-cap-115/evidence.json'


class HashSignatureTrackerCapTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_censuses(self):
        self.assertEqual(self.result['cap']['count_direct_calls'], ['0x537b11e', '0x537bf2e'])
        self.assertEqual(self.result['repeat_signer']['key_insert_calls'], ['0x537b342', '0x537c152'])
        self.assertEqual(self.result['repeat_signer']['sender_insert_calls'], ['0x537b2f6', '0x537c106'])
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

    def test_cap_rejected(self):
        # cmp rax, 0x897 -> 0x898
        self._rejects(self._patch(0x537bf33 + 2, b'\x98'))

    def test_resolved_skip_rejected(self):
        # je 0x4e40d90 -> jne (count the resolved digest)
        self._rejects(self._patch(0x4e40ff0 + 1, b'\x85'))

    def test_btree_hit_polarity_rejected(self):
        # xor al, 1 -> xor al, 0
        self._rejects(self._patch(0x4e4107f + 1, b'\x00'))

    def test_ring_hit_polarity_rejected(self):
        # sete al -> setne al
        self._rejects(self._patch(0x4e410bd + 1, b'\x95'))

    def test_collection_choice_rejected(self):
        # cmp byte [rax], 1 -> 0
        self._rejects(self._patch(0x4e40ffb + 2, b'\x00'))

    def test_replace_rejected(self):
        # mov ecx, 1 (Some(old)) -> 0
        self._rejects(self._patch(0x4dd2b8b + 1, b'\x00'))

    def test_tag_rejected(self):
        # mov edi, 11 -> 10 in the second update
        self._rejects(self._patch(0x5afb063 + 1, b'\x0a'))

    def test_location_line_rejected(self):
        # hash_signature_tracker.rs:107 -> 108
        self._rejects(self._patch(packet.LOC_107 + 16, b'\x6c'))



class ExactTypeControls(unittest.TestCase):
    def test_census_bind_render_exact(self):
        import struct
        from unittest import mock
        class Target(int):
            pass
        class Targets(list):
            pass
        class Fdes(list):
            pass
        class ResultDict(dict):
            pass
        code = b'\xe8' + struct.pack('<i', 0x200 - 5) + b'\x90' * 10
        data = code + b'\x00' * 50
        with mock.patch.object(packet, 'text', lambda data: (0, data)):
            self.assertEqual(packet.call_census(data, [0x200]), {0x200: [0]})
            self.assertEqual(packet.call_census(data, (0x200,)), {0x200: [0]})
            for fn, args in ((packet.call_census, (bytearray(data), [0x200])),
                             (packet.call_census, (data, Targets([0x200]))),
                             (packet.call_census, (data, [True])),
                             (packet.call_census, (data, [Target(0x200)])),
                             (packet.call_census, (data, [512.0]))):
                with self.assertRaisesRegex(ValueError, 'exact'):
                    fn(*args)
        for fn, args in ((packet.bind, (bytearray(data), [])),
                         (packet.bind, (data, Fdes())),
                         (packet.bind, (data, ()))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaisesRegex(ValueError, 'exact'):
            packet.render(ResultDict(a=1))


class HashSignatureTrackerCapRenderExactTest(unittest.TestCase):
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
        cases = [('re', lambda: packet.call_census(b'', ())), ('FIXED', lambda: packet.bind(b'', ())), ('json', lambda: packet.render({})), ('ROOT', lambda: packet.generate())]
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
            'hash_signature_tracker_cap_115_alias_subject',
            root_dir / 'tools' / 'hash_signature_tracker_cap_115.py')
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
