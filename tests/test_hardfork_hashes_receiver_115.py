"""Node #115 hardfork_hashes channel: sender origin, push/pop census, l1 hash. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import hardfork_hashes_receiver_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-hardfork-hashes-receiver-115/evidence.json'


class HardforkHashesReceiverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_censuses(self):
        ch = self.result['channel']
        self.assertEqual(ch['push_sites'], {'0x59ed370': '0x59ec200', '0x5a3459c': '0x5a34440',
                                            '0x5a6cb1d': '0x5a6c8f0', '0x5a6dc49': '0x5a6db30'})
        self.assertEqual(ch['callers_0x5a6db30'], ['0x5443930', '0x59ec200'])
        rx = self.result['receive']
        self.assertEqual(rx['pop_callers'], ['0x5a8b510', '0x5a8d5b0'])
        self.assertEqual(rx['second_pop_callers'], ['0x2c8f050', '0x2c92fb0', '0x2cda0b0', '0x2cdca20'])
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

    def test_closure_sender_offset_rejected(self):
        # driver: mov rbx, [rax+0x28] -> [rax+0x20]
        self._rejects(self._patch(0x5a3455d + 3, b'\x20'))

    def test_poller_state_offset_rejected(self):
        # lea rax, [rbx+0x9d0] -> [rbx+0x9d8]
        self._rejects(self._patch(0x2aed259 + 3, b'\xd8'))

    def test_closure_size_rejected(self):
        # mov edx, 0xb8 -> 0xb0
        self._rejects(self._patch(0x5a6ce43 + 1, b'\xb0'))

    def test_block_size_rejected(self):
        # push: mov edi, 0x520 -> 0x510
        self._rejects(self._patch(0x581a577 + 1, b'\x10'))

    def test_slot_stride_rejected(self):
        # pop: lea rdx, [rdx+rdx*4] -> [rdx+rdx*2]
        self._rejects(self._patch(0x58198f0 + 3, b'\x52'))

    def test_blocking_flag_rejected(self):
        # worker: mov edx, 1 -> 0
        self._rejects(self._patch(0x54847a5 + 1, b'\x00'))

    def test_l1_hash_string_rejected(self):
        # 'computed l1 hash' -> 'computed l2 hash'
        self._rejects(self._patch(0x431bdb + 10, b'2'))

    def test_second_pop_block_size_rejected(self):
        # second pop: mov esi, 0x520 -> 0x500
        self._rejects(self._patch(0x2ccf506 + 1, b'\x00'))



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
        # read_va resolves a virtual address in an ELF image.
        self.assertEqual(packet.rip_target(packet.TARGET.read_bytes(), 0x5a6ce51,
                                           b'\x48\x8d\x3d', 7), 0x93afe8)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        from pathlib import Path as _P
        class _SubPath(_P):
            pass
        for fn, args, kw in ((packet.rip_target, (Blob(b'\x48\x8d\x05\x01\x00\x00\x00'), 0, b'\x48\x8d\x05', 7), {}),
                         (packet.rip_target, (b'\x48\x8d\x05\x01\x00\x00\x00', Va(0), b'\x48\x8d\x05', 7), {}),
                         (packet.rip_target, (b'\x48\x8d\x05\x01\x00\x00\x00', 0, Blob(b'\x48\x8d\x05'), 7), {}),
                         (packet.rip_target, (b'\x48\x8d\x05\x01\x00\x00\x00', 0, b'\x48\x8d\x05', True), {}),
                         (packet.block_frees, (Blob(b'x'), []), {}),
                         (packet.block_frees, (b'x', Keys([])), {}),
                         (packet.bind, (Blob(b'x'), []), {}),
                         (packet.bind, (b'x', Keys([])), {}),
                         (packet.render, (Map({'a': 1}),), {}),
                         (packet.generate, (_SubPath('x'),), {}),
                         (packet.generate, (), {'output': _SubPath('y')})):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args, **kw)


class HardforkHashesReceiverRenderExactTest(unittest.TestCase):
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
        cases = [('struct', lambda: packet.rip_target(b'\x00' * 8, 0, b'', 4)), ('json', lambda: packet.render({'a': 1})), ('FIXED', lambda: packet.bind(b'', [])), ('re', lambda: packet.block_frees(b'', [])), ('PUSH_SITES', lambda: packet.bind(b'', []))]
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
            'hardfork_hashes_receiver_115_alias_subject',
            root_dir / 'tools' / 'hardfork_hashes_receiver_115.py')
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
