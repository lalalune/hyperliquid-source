"""Node #115 l1 hash input and callers. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
from elf_index import sections
import l1_hash_input_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-l1-hash-input-115/evidence.json'


class L1HashInputTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_shape(self):
        l1 = self.result['l1_hash']
        self.assertEqual(l1['formula'], 'BLAKE3(BLAKE3(bytes[ptr..ptr+len]) || digest32)')
        self.assertEqual(l1['direct_calls'], ['0x452ac61', '0x452ad4f'])
        self.assertEqual(self.result['helper']['direct_calls'], 7)
        self.assertEqual(len(self.result['call_sites']), 7)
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

    def test_len_field_rejected(self):
        # mov r13, [r14+8] -> [r14+0x18]
        self._rejects(self._patch(0x457cf8d + 3, b'\x18'))

    def test_digest_pointer_rejected(self):
        # mov rax, [r14+0x10] -> [r14+0x18]
        self._rejects(self._patch(0x457d066 + 3, b'\x18'))

    def test_second_update_length_rejected(self):
        # mov edx, 0x20 -> 0x10
        self._rejects(self._patch(0x457d171 + 1, b'\x10'))

    def test_output_store_rejected(self):
        # movupd [rbx+0x10] -> [rbx+0x18]
        self._rejects(self._patch(0x457d195 + 4, b'\x18'))

    def test_helper_passthrough_rejected(self):
        # mov rsi, r15 -> mov rsi, r14
        self._rejects(self._patch(0x452ac5e + 2, b'\xf6'))

    def test_worker_height_rejected(self):
        # mov r15, [rbx+0x28] -> [rbx+0x30]
        self._rejects(self._patch(0x5484687 + 3, b'\x30'))

    def test_worker_digest_source_rejected(self):
        # movups xmm0, [rsp+0x80] -> [rsp+0x88]
        self._rejects(self._patch(0x548475b + 4, b'\x88'))

    def test_log_template_rejected(self):
        # 'computed l1 hash' -> 'computed l2 hash'
        self._rejects(self._patch(packet.LOG[0] + 11, b'2'))



class ExactTypeControls(unittest.TestCase):
    def test_exact_operand_types(self):
        from unittest import mock
        class ResultDict(dict): pass
        class FdesList(list): pass
        data = bytes(64)
        fdes = [{'start': 0x1000, 'end': 0x2000}]
        self.assertEqual(packet.frame_start(fdes, 0x1800), 0x1000)
        for args in ((FdesList(fdes), 0x1800), ([{'start': 0, 'end': 2}], True)):
            with self.assertRaises(ValueError):
                packet.frame_start(*args)
        def fake_read(d, va, n):
            return packet.LOG[1] if va == packet.LOG[0] else bytes.fromhex('ba01000000')
        calls = {packet.L1: [0x452ac61, 0x452ad4f],
                 packet.HELPER: sorted(packet.CALL_SITES)}
        with mock.patch.object(packet, 'fixed', lambda *a: None), \
             mock.patch.object(packet, 'rip_target',
                               lambda d, va, p, l: next(x[3] for x in packet.REFERENCES if x[0] == va)), \
             mock.patch.object(packet, 'read_va', fake_read), \
             mock.patch.object(packet, 'direct_calls', lambda d, target: calls[target]), \
             mock.patch.object(packet, 'frame_start',
                               lambda f, va: packet.CALL_SITES[va][0]):
            self.assertEqual(packet.bind(data, fdes)['sha256'], packet.SHA256)
            for args in ((bytearray(data), fdes), (data, FdesList(fdes))):
                with self.assertRaises(ValueError):
                    packet.bind(*args)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))

    def test_frame_start_entries_exact(self):
        class Frame(dict):
            pass
        self.assertEqual(
            packet.frame_start([{'start': 0x1000, 'end': 0x2000}], 0x1800),
            0x1000)
        for fdes in ([Frame(start=0x1000, end=0x2000)],
                     [{'start': True, 'end': 2}],
                     [{'start': 0.0, 'end': 2.0}],
                     [{'start': 0x1000}],
                     [{'start': 0x1000, 'end': '0x2000'}]):
            with self.assertRaisesRegex(ValueError, 'exact dict FDE'):
                packet.frame_start(fdes, 1)


class ExactEvidenceRenderTests(unittest.TestCase):
    def test_render_refuses_inexact_evidence(self):
        for bad in ({'a': (1,)}, {1: 'a'}, {'a': float('nan')},
                    {'a': 1.5}, {'a': b'x'}, {'a': [{'b': (2,)}]},
                    {'a': '\ud800'}):
            with self.assertRaises(ValueError):
                packet.render(bad)
        self.assertEqual(packet.render({'a': [1, True, None, 'x']}),
                         b'{\n  "a": [\n    1,\n    true,\n    null,\n'
                         b'    "x"\n  ]\n}\n')
    def test_render_refuses_cyclic_evidence(self):
        cyclic_dict = {}
        cyclic_dict['a'] = cyclic_dict
        cyclic_list = []
        cyclic_list.append(cyclic_list)
        mixed = {'a': []}
        mixed['a'].append(mixed)
        for bad in (cyclic_dict, {'a': cyclic_list}, mixed):
            with self.assertRaisesRegex(ValueError, 'acyclic'):
                packet.render(bad)
        # A shared acyclic sub-container is not a cycle: it renders
        # at each use, exactly as before.
        class EqMeta(type):
            def __eq__(cls, other):
                return True

            __hash__ = type.__hash__

        class ForeignContainer(metaclass=EqMeta):
            pass

        with self.assertRaises(ValueError):
            packet.render({'a': ForeignContainer()})
        shared = {'x': 1}
        self.assertEqual(
            packet.render({'a': shared, 'b': [shared]}),
            b'{\n  "a": {\n    "x": 1\n  },\n'
            b'  "b": [\n    {\n      "x": 1\n    }\n  ]\n}\n')

    def test_frame_start_refuses_inverted_entries(self):
        for fdes in ([{'start': 0x2000, 'end': 0x1000}],
                     [{'start': 0x1000, 'end': 0x1000}],
                     [{'start': 0x1000, 'end': 0x2000},
                      {'start': 0x3000, 'end': 0x3000}]):
            with self.assertRaises(ValueError):
                packet.frame_start(fdes, 0x1800)
        self.assertEqual(
            packet.frame_start([{'start': 0x1000, 'end': 0x2000}], 0x1800),
            0x1000)

    def test_frame_start_refuses_out_of_u64_vas(self):
        # ELF VAs are qwords: negative or >=2**64 spellings are
        # no address in the #115 binary.
        for fdes, va in (
                ([{'start': -0x1000, 'end': 0}], -1),
                ([{'start': 1 << 64, 'end': (1 << 64) + 0x1000}],
                 (1 << 64) + 1),
                ([{'start': 0, 'end': 1 << 65}], (1 << 64) + 5),
                ([{'start': 0x1000, 'end': 0x2000}], -1),
                ([{'start': 0x1000, 'end': 0x2000}], 1 << 64)):
            with self.assertRaises(ValueError):
                packet.frame_start(fdes, va)
        # The exclusive end may be exactly 2**64.
        self.assertEqual(
            packet.frame_start(
                [{'start': (1 << 64) - 0x1000, 'end': 1 << 64}],
                (1 << 64) - 1),
            (1 << 64) - 0x1000)

    def test_pinned_tables_read_only(self):
        with self.assertRaises(TypeError):
            packet.FIXED[0x457cf71] = '00'
        with self.assertRaises(TypeError):
            packet.CALL_SITES[0x54847aa] = (0, 'x')

if __name__ == '__main__':
    unittest.main()
