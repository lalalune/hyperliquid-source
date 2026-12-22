"""Node #115 verify_peer future and its caller. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
import verify_peer_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-verify-peer-115/evidence.json'


class VerifyPeerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        cls.result = packet.bind(cls.data)

    def test_request_and_timeout(self):
        self.assertEqual(self.result['request']['timeout_seconds'], 5.0)
        self.assertIn('0xfa1 (4001)', self.result['request']['address'])
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_census(self):
        census = self.result['census']
        self.assertEqual(census['direct_calls_to_verify'], ['0x2acd8c1', '0x2ad028b', '0x2ad17db', '0x2ad42b3'])
        self.assertEqual(census['direct_calls_to_gossip_rpc'], ['0x2adacc4', '0x2adee64', '0x2ae097f'])
        self.assertEqual(census['direct_calls_to_mark_verified'], [])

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

    def test_port_rejected(self):
        # word 0xfa1 -> 0xfa2
        self._rejects(self._patch(0x2ae0b6b + 4, b'\xa2'))

    def test_timeout_constant_rejected(self):
        # 5.0 -> 6.0 in the rodata copy
        self._rejects(self._patch(packet.FIVE, struct.pack('<d', 6.0)))

    def test_address_source_rejected(self):
        # mov eax, [rbx+5] -> [rbx+9]
        self._rejects(self._patch(0x2ae0b4c + 2, b'\x09'))

    def test_continue_tag_rejected(self):
        # cmp bpl, 0x44 -> 0x43
        self._rejects(self._patch(0x2ae0b0e + 3, b'\x43'))

    def test_counter_saturation_rejected(self):
        # cmovne -> cmove
        self._rejects(self._patch(0x2ad0343 + 2, b'\x44'))

    def test_failure_text_rejected(self):
        # dropping connection -> dropping connectiom
        self._rejects(self._patch(0x6056de + 18, b'm'))

    def test_verified_text_rejected(self):
        # marking node_ip as verified -> ... verifieD
        self._rejects(self._patch(0x919921 + 26, b'D'))

    def test_resume_table_rejected(self):
        # first resume entry moved by one byte
        raw = self.data
        sec = next(s for s in sections(raw) if s['address'] <= packet.RESUME_TABLE < s['address'] + s['size'])
        off = sec['offset'] + packet.RESUME_TABLE - sec['address']
        value = struct.unpack_from('<i', raw, off)[0] + 1
        self._rejects(self._patch(packet.RESUME_TABLE, struct.pack('<i', value)))



class ExactTypeControls(unittest.TestCase):
    def test_exact_operand_types(self):
        import struct
        from unittest import mock
        class ResultDict(dict):
            pass
        raw = bytearray(200)
        raw[0:6] = b'\xff\x15' + struct.pack('<i', 0x200 - 6)
        raw[16:21] = b'\xe8' + struct.pack('<i', 0x200 - 21)
        raw[64:88] = struct.pack('<QQq', 0x300, 8, 0x400)
        data = bytes(raw)
        secs = [{'type': 1, 'address': 0, 'size': len(data), 'offset': 0, 'name': '.text'},
                {'type': 4, 'address': 0x1000, 'size': 24, 'offset': 64, 'name': '.rela'}]
        with mock.patch.object(packet, 'sections', lambda data: secs):
            self.assertEqual(packet.read_va(data, 0, 2), b'\xff\x15')
            self.assertEqual(packet.relative_relocations(data), {0x300: 0x400})
            self.assertEqual(packet.direct_calls(data, 0x200), [16])
            for fn, args in ((packet.read_va, (bytearray(data), 0, 2)),
                             (packet.read_va, (data, True, 2)),
                             (packet.read_va, (data, 0, True)),
                             (packet.relative_relocations, (bytearray(data),)),
                             (packet.direct_calls, (bytearray(data), 0x200)),
                             (packet.direct_calls, (data, float(0x200)))):
                with self.assertRaises(ValueError):
                    fn(*args)
        for table in (packet.STRINGS, packet.SLOTS, packet.FIXED):
            with self.assertRaises(TypeError):
                table[0] = b'x'
        for fn, args in ((packet.read_va, (data, 0, -1)),
                         (packet.read_va, (data, -1, 2)),
                         (packet.direct_calls, (data, -1)),
                         (packet.direct_calls, (data, 1 << 64))):
            with self.assertRaises(ValueError):
                fn(*args)
        with self.assertRaises(ValueError):
            packet.bind(bytearray(data))
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))
        # render must not let json.dumps coerce evidence spellings:
        # int/str-subclass keys, tuples, str/int/dict subclasses,
        # non-finite floats (non-JSON NaN/Infinity tokens), and
        # bytes/set values (raw TypeError before) all refuse, while
        # the packet's exact finite float timeout still renders.
        class Text(str):
            pass
        class Number(int):
            pass
        self.assertEqual(packet.render({'timeout_seconds': 5.0}),
                         b'{\n  "timeout_seconds": 5.0\n}\n')
        for bogus in ({1: 'a'}, {Text('a'): 1}, {'a': (1, 2)},
                      {'a': Text('x')}, {'a': Number(1)},
                      {'a': ResultDict(b=1)}, {'a': float('nan')},
                      {'a': float('inf')}, {'a': float('-inf')},
                      {'a': b'x'}, {'a': {1, 2}}):
            with self.assertRaises(ValueError):
                packet.render(bogus)


class VerifyPeerRenderCycleTest(unittest.TestCase):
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


class VerifyPeerSurrogateRenderTest(unittest.TestCase):
    def test_render_refuses_surrogate_text(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 instead of refusing.
        self.assertEqual(packet.render({'a': 'x'}), b'{\n  "a": "x"\n}\n')
        for bad in ({'a': '\ud800'}, {'\ud800': 1}, {'a': ['\udfff']}):
            with self.assertRaises(ValueError):
                packet.render(bad)


if __name__ == '__main__':
    unittest.main()
