"""Node #115 hardfork_hashes read at the slow driver start. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import hardfork_hashes_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-hardfork-hashes-115/evidence.json'


class HardforkHashesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_census(self):
        census = self.result['direct_call_census']
        self.assertEqual(census['0x5647720'], ['0x5a34472'])
        self.assertEqual(len(census['0x5484670']), 6)
        self.assertIn('0x54847aa', census['0x452aab0'])
        self.assertIn('0x5a3459c', census['0x581a4f0'])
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

    def test_name_rejected(self):
        # hardfork_hashes -> hardfork_hashez
        self._rejects(self._patch(0x93b070 + 14, b'z'))

    def test_name_length_rejected(self):
        # mov ecx, 15 -> 14
        self._rejects(self._patch(0x5a3446d + 1, b'\x0e'))

    def test_send_gate_rejected(self):
        # cmp byte [rax], 0 -> 1
        self._rejects(self._patch(0x5a34517 + 2, b'\x01'))

    def test_height_offset_rejected(self):
        # mov r15, [rbx+0x28] -> [rbx+0x30]
        self._rejects(self._patch(0x5484687 + 3, b'\x30'))

    def test_minute_block_rejected(self):
        # cmp rax, [r13+0xb60] -> [r13+0xb68]
        self._rejects(self._patch(0x5647854 + 3, b'\x68'))

    def test_serialiser_config_rejected(self):
        # 0x01000400 -> 0x01000401
        self._rejects(self._patch(0x4e4b8c1 + 4, b'\x01'))

    def test_increment_constant_rejected(self):
        # 0.05 -> 0.06
        self._rejects(self._patch(0x453538, struct.pack('<d', 0.06)))

    def test_worker_call_rejected(self):
        # call 0x5484670 retargeted by one byte
        raw = self.data
        self._rejects(self._patch(0x4fc3764 + 1, bytes([(packet.read_va(raw, 0x4fc3765, 1)[0] + 1) & 0xff])))



class ExactTypeControls(unittest.TestCase):
    def test_exact_operands(self):
        import struct
        from unittest import mock
        class Va(int):
            pass
        class Fdes(list):
            pass
        class ResultDict(dict):
            pass
        data = b'\xe8' + struct.pack('<i', 0x200 - 5) + b'\x90' * 16
        with mock.patch.object(packet, 'read_va', lambda data, va, size: data[va:va + size]):
            self.assertEqual(packet.call_target(data, 0), 0x200)
            self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
            for fn, args in ((packet.call_target, (bytearray(data), 0)),
                             (packet.call_target, (data, True)),
                             (packet.call_target, (data, Va(0))),
                             (packet.bind, (bytearray(data), [])),
                             (packet.bind, (data, Fdes())),
                             (packet.render, (ResultDict(a=1),))):
                with self.assertRaisesRegex(ValueError, 'exact'):
                    fn(*args)

    def test_render_exact_evidence_contents(self):
        # render() checked only the outer dict: json.dumps then
        # respelled an int key as a string, a tuple as a list, and
        # str/int/dict subclasses as their face values, emitted
        # invalid NaN/Infinity tokens, and crashed raw TypeError
        # on a bytes leaf. Every non-exact spelling now refuses.
        class LeafStr(str):
            pass
        class LeafInt(int):
            pass
        class LeafDict(dict):
            pass
        cyclic = {}
        cyclic['self'] = cyclic
        for bad in ({1: 'x'}, {'a': LeafStr('x')}, {'a': LeafInt(1)},
                    {'a': (1, 2)}, {'a': LeafDict(b=1)},
                    {'a': float('nan')}, {'a': float('inf')},
                    {'a': b'x'}, cyclic):
            with self.assertRaisesRegex(ValueError, 'exact|acyclic'):
                packet.render(bad)
        # Exact evidence still renders byte-identically, including
        # a shared (non-cyclic) sub-dict rendered twice.
        shared = {'x': [1, 'a', True, None, 1.5]}
        self.assertEqual(packet.render({'a': shared, 'b': shared}),
                         packet.render({'b': {'x': [1, 'a', True, None, 1.5]},
                                        'a': {'x': [1, 'a', True, None, 1.5]}}))
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')


class HardforkHashesSurrogateRenderTest(unittest.TestCase):
    def test_render_refuses_surrogate_text(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 instead of refusing.
        self.assertEqual(packet.render({'a': 'x'}), b'{\n  "a": "x"\n}\n')
        for bad in ({'a': '\ud800'}, {'\ud800': 1}, {'a': ['\udfff']}):
            with self.assertRaises(ValueError):
                packet.render(bad)


class DeletedModuleFieldTests(unittest.TestCase):
    def test_deleted_module_fields_refused(self):
        cases = [('struct', lambda: packet.call_target(b'\xe8\x00\x00\x00\x00', 0)), ('json', lambda: packet.render({'a': 1})), ('BODY', lambda: packet.bind(b'', [])), ('FIXED', lambda: packet.bind(b'', [])), ('_refuse_surrogate_text', lambda: packet.render({'a': 1}))]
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
            'hardfork_hashes_115_alias_subject',
            root_dir / 'tools' / 'hardfork_hashes_115.py')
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
