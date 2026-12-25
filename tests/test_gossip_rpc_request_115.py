"""Node #115 gossip_rpc_request step before verify_peer. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import gossip_rpc_request_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-gossip-rpc-request-115/evidence.json'


class GossipRpcRequestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_summary(self):
        self.assertIn('4002', self.result['inner_future']['connect_address'])
        self.assertIn('10.0', self.result['gossip_rpc_request']['limit'])
        self.assertEqual(self.result['caller_plus_0x1268']['stores'], [])
        self.assertEqual(len(self.result['caller_plus_0x1268']['loads']), 8)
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

    def test_port_rejected(self):
        # 0xfa2 (4002) -> 0xfa1 (4001)
        self._rejects(self._patch(0x2b69dbb + 7, b'\xa1'))

    def test_limit_rejected(self):
        # 10.0 -> 20.0
        self._rejects(self._patch(0x2ae0175 + 2, struct.pack('<d', 20.0)))

    def test_pending_tag_rejected(self):
        # cmp bpl, 0x46 -> 0x47
        self._rejects(self._patch(0x2ae0461 + 3, b'\x47'))

    def test_timeout_tag_rejected(self):
        # mov bpl, 0x2f -> 0x30
        self._rejects(self._patch(0x2ae05c7 + 2, b'\x30'))

    def test_retry_count_rejected(self):
        # 11 -> 12
        self._rejects(self._patch(0x2b69e4d + 7, b'\x0c'))

    def test_send_limit_rejected(self):
        # 60.0 -> 30.0
        self._rejects(self._patch(0x2b6a676 + 2, struct.pack('<d', 30.0)))

    def test_name_rejected(self):
        # gossip_rpc_request -> gossip_rpc_requesT
        self._rejects(self._patch(0x605aac + 17, b'T'))

    def test_caller_store_rejected(self):
        # turn the load at 0x2aceafc (mov eax, [rbx+0x1268]) into a store
        self._rejects(self._patch(0x2aceafc, b'\x89'))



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
        data = b'\xe8' + struct.pack('<i', 0x200 - 5) + b'\x8b\x83' + struct.pack('<i', 0x1268) + b'\x90' * 16
        secs = [{'name': '.text', 'type': 1, 'address': 0, 'offset': 0, 'size': len(data)}]
        with mock.patch.object(packet, 'sections', lambda data: secs):
            self.assertEqual(packet.read_va(data, 0, 1), b'\xe8')
            self.assertIsNone(packet.fixed(data, 0, 'e8'))
            self.assertEqual(packet.rip_target(data, 0, b'\xe8', 5), 0x200)
            self.assertEqual(packet.text(data), (0, data))
            self.assertEqual(packet.direct_calls(data, 0x200), [0])
            self.assertEqual(packet.frame([{'start': 0, 'end': 16}], 5), (0, 16))
            self.assertEqual(packet.disp_uses(data, 5, len(data), 0x1268)['load'], [5])
            self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
            for fn, args in ((packet.read_va, (bytearray(data), 0, 1)),
                             (packet.read_va, (data, True, 1)),
                             (packet.read_va, (data, 0, Va(1))),
                             (packet.fixed, (data, 0, b'e8')),
                             (packet.fixed, (bytearray(data), 0, 'e8')),
                             (packet.rip_target, (data, 0, bytearray(b'\xe8'), 5)),
                             (packet.rip_target, (data, Va(0), b'\xe8', 5)),
                             (packet.text, (bytearray(data),)),
                             (packet.direct_calls, (bytearray(data), 0x200)),
                             (packet.direct_calls, (data, Va(0x200))),
                             (packet.frame, (Fdes([{'start': 0, 'end': 16}]), 5)),
                             (packet.frame, ([{'start': 0, 'end': 16}], 5.0)),
                             (packet.disp_uses, (bytearray(data), 5, len(data), 0x1268)),
                             (packet.disp_uses, (data, 5, len(data), Va(0x1268))),
                             (packet.bind, (bytearray(data), [])),
                             (packet.bind, (data, Fdes())),
                             (packet.render, (ResultDict(a=1),))):
                with self.assertRaisesRegex(ValueError, 'exact'):
                    fn(*args)

    def test_native_width_bounds(self):
        from unittest import mock
        data = b'\xe8' + struct.pack('<i', 0x200 - 5) + b'\x8b\x83' + struct.pack('<i', 0x1268) + b'\x90' * 16
        secs = [{'name': '.text', 'type': 1, 'address': 0, 'offset': 0, 'size': len(data)}]
        with mock.patch.object(packet, 'sections', lambda data: secs):
            self.assertEqual(packet.read_va(data, 0, 1), b'\xe8')
            self.assertIsNone(packet.fixed(data, 0, 'e8'))
            self.assertEqual(packet.rip_target(data, 0, b'\xe8', 5), 0x200)
            for fn, args in ((packet.read_va, (data, 0, -1)),
                             (packet.read_va, (data, -1, 1)),
                             (packet.read_va, (data, 1 << 64, 0)),
                             (packet.read_va, (data, 0, 1 << 64)),
                             (packet.fixed, (data, 0, '')),
                             (packet.fixed, (data, 0, 'E8')),
                             (packet.fixed, (data, 0, 'e 8')),
                             (packet.fixed, (data, 0, 'e')),
                             (packet.rip_target, (data, 0, b'\xe8', 4)),
                             (packet.rip_target, (data, 0, b'\xe8', 6)),
                             (packet.rip_target, (data, 0, b'', 4)),
                             (packet.direct_calls, (data, -1)),
                             (packet.direct_calls, (data, 1 << 64)),
                             (packet.frame, ([{'start': 0, 'end': 16}], -1)),
                             (packet.frame, ([{'start': 0, 'end': 16}], 1 << 64)),
                             (packet.disp_uses, (data, 5, 4, 0x1268)),
                             (packet.disp_uses, (data, -1, len(data), 0x1268)),
                             (packet.disp_uses, (data, 5, len(data), 1 << 31)),
                             (packet.disp_uses, (data, 5, len(data), -(1 << 31) - 1))):
                with self.assertRaises(ValueError):
                    fn(*args)



class ExactTypeControls_pr13328(unittest.TestCase):
    def test_exact_operands(self):
        import struct
        from unittest import mock
        class Va(int):
            pass
        class Fdes(list):
            pass
        class ResultDict(dict):
            pass
        data = b'\xe8' + struct.pack('<i', 0x200 - 5) + b'\x8b\x83' + struct.pack('<i', 0x1268) + b'\x90' * 16
        secs = [{'name': '.text', 'type': 1, 'address': 0, 'offset': 0, 'size': len(data)}]
        with mock.patch.object(packet, 'sections', lambda data: secs):
            self.assertEqual(packet.read_va(data, 0, 1), b'\xe8')
            self.assertIsNone(packet.fixed(data, 0, 'e8'))
            self.assertEqual(packet.rip_target(data, 0, b'\xe8', 5), 0x200)
            self.assertEqual(packet.text(data), (0, data))
            self.assertEqual(packet.direct_calls(data, 0x200), [0])
            self.assertEqual(packet.frame([{'start': 0, 'end': 16}], 5), (0, 16))
            self.assertEqual(packet.disp_uses(data, 5, len(data), 0x1268)['load'], [5])
            self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
            for fn, args in ((packet.read_va, (bytearray(data), 0, 1)),
                             (packet.read_va, (data, True, 1)),
                             (packet.read_va, (data, 0, Va(1))),
                             (packet.fixed, (data, 0, b'e8')),
                             (packet.fixed, (bytearray(data), 0, 'e8')),
                             (packet.rip_target, (data, 0, bytearray(b'\xe8'), 5)),
                             (packet.rip_target, (data, Va(0), b'\xe8', 5)),
                             (packet.text, (bytearray(data),)),
                             (packet.direct_calls, (bytearray(data), 0x200)),
                             (packet.direct_calls, (data, Va(0x200))),
                             (packet.frame, (Fdes([{'start': 0, 'end': 16}]), 5)),
                             (packet.frame, ([{'start': 0, 'end': 16}], 5.0)),
                             (packet.disp_uses, (bytearray(data), 5, len(data), 0x1268)),
                             (packet.disp_uses, (data, 5, len(data), Va(0x1268))),
                             (packet.bind, (bytearray(data), [])),
                             (packet.bind, (data, Fdes())),
                             (packet.render, (ResultDict(a=1),))):
                with self.assertRaisesRegex(ValueError, 'exact'):
                    fn(*args)


class FrameEntryExactTypeControls(unittest.TestCase):
    def test_frame_entries_exact(self):
        class EntryDict(dict):
            pass
        self.assertEqual(packet.frame([{'start': 0, 'end': 16}], 5), (0, 16))
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        for fdes in ([EntryDict(start=0, end=16)],
                     [{'start': True, 'end': 16}],
                     [{'start': 0, 'end': True}]):
            with self.assertRaisesRegex(ValueError, 'exact'):
                packet.frame(fdes, 5)


class GossipRpcRequestRenderExactTest(unittest.TestCase):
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
            'gossip_rpc_request_115_alias_subject',
            root_dir / 'tools' / 'gossip_rpc_request_115.py')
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
