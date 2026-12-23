"""Node #115 liner flush interval and flush gate. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
import abci_step_observer_flush_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-step-observer-flush-115/evidence.json'


class AbciStepObserverFlushTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_interval_source(self):
        init = self.result['initializer']
        self.assertEqual(init['env_name'], 'LINER_FLUSH_PERIOD')
        self.assertIn('-> 60.0', init['lookup'])
        self.assertIn('liner.rs:17:74', init['parse'])
        self.assertIn('liner.rs:17:84', init['check'])
        cell = self.result['interval_global']
        self.assertEqual(cell['relocations_into_cell'], ['0x64e0030'])
        self.assertEqual(cell['rip_relative_refs_to_cell'], 0)
        self.assertEqual(cell['slot_loads'], ['0x14c3b6f'])
        self.assertEqual(cell['open_slot_calls'], 104)
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_check_predicate(self):
        self.assertEqual(self.result['initializer']['check_samples'],
                         {'0.0': True, '-0.0': True, '5e-324': True, '60.0': True, '1e300': True,
                          '-1.0': False, '-5e-324': False, 'inf': False, 'nan': False})

    def test_writer_states_start_none(self):
        states = self.result['observer_writer_states']
        self.assertEqual(states['object_0xb0_copies_into_plus_0x98'], ['0x1548da1'])
        self.assertEqual(states['constructor_slot_calls'], 35)

    def test_committed_packet_matches(self):
        self.assertEqual(packet.render(self.result), PACKET.read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(packet.main(['--out', tmp, '--check']), 0)

    def _patch(self, va, new):
        broken = bytearray(self.data)
        off, old = packet.read_va(self.data, va, len(new))
        self.assertEqual(len(old), len(new))
        broken[off:off + len(new)] = new
        return bytes(broken)

    def _rejects(self, data):
        with self.assertRaises(ValueError):
            packet.bind(data, self.fdes)

    def test_env_name_rejected(self):
        # LINER_FLUSH_PERIOD -> LINER_FLUSH_PERIOE
        self._rejects(self._patch(packet.ENV_NAME[0] + 17, b'E'))

    def test_default_rejected(self):
        # 60.0 -> 61.0
        self._rejects(self._patch(packet.DEFAULT, struct.pack('<d', 61.0)))

    def test_state_at_rest_rejected(self):
        # state dword 3 -> 0 (would read as complete)
        self._rejects(self._patch(packet.GLOBAL + 8, b'\x00'))

    def test_location_line_rejected(self):
        # liner.rs:17:74 -> 18:74
        self._rejects(self._patch(packet.LOC_PARSE + 16, b'\x12'))

    def test_check_sign_rejected(self):
        # setns al -> sets al
        self._rejects(self._patch(0x14c483d, b'\x0f\x98'))

    def test_gate_date_compare_rejected(self):
        # setl dl -> setg dl
        self._rejects(self._patch(0x154cf77, b'\x0f\x9f'))

    def test_gate_fraction_compare_rejected(self):
        # jb -> jbe (flush on equal time)
        self._rejects(self._patch(0x154cfb4, b'\x76'))

    def test_gate_divisor_rejected(self):
        # 0x112e0be826d694b3 -> 0x112e0be826d694b4
        self._rejects(self._patch(0x154cebe, b'\xb4'))

    def test_constructor_none_rejected(self):
        # movabs rax, 0x8000000000000000 -> 0
        self._rejects(self._patch(0x1548bdd + 9, b'\x00'))

    def test_observer_skip_rejected(self):
        # jo 0x1548657 -> jno
        self._rejects(self._patch(0x1548884, b'\x0f\x81'))

    def test_second_state_offset_rejected(self):
        # 0x1548db5 lea rdi, [r14+0x148] -> [r14+0x98]
        self._rejects(self._patch(0x1548db5 + 3, b'\x98\x00'))



class ExactTypeControls(unittest.TestCase):
    def test_read_rip_fixed_reloc_dyn_frame_text_slot_accepted_render_exact(self):
        import struct
        from unittest import mock
        class HexStr(str):
            pass
        class ResultDict(dict):
            pass
        code = (b'\xe8' + struct.pack('<i', 0x100 - 5) + b'\x90\x90'
                + b'\xff\x15' + struct.pack('<i', 0x200 - 13))
        data = code + struct.pack('<I', 1) + b'\x00' * 20 + b'\x00memcpy\x00'
        secs = [{'type': 1, 'address': 0, 'size': len(code), 'offset': 0, 'name': '.text'},
                {'type': 11, 'address': 4096, 'size': 24, 'offset': len(code), 'name': '.dynsym'},
                {'type': 3, 'address': 8192, 'size': 8, 'offset': len(code) + 24, 'name': '.dynstr'}]

        with mock.patch.object(packet, 'sections', lambda data: secs):
            self.assertEqual(packet.read_va(data, 5, 2), (5, b'\x90\x90'))
            self.assertEqual(packet.rip_target(data, 0, b'\xe8', 5), 0x100)
            self.assertIsNone(packet.fixed(data, 5, '9090'))
            self.assertEqual(packet.relocations(data), ({}, {}))
            self.assertEqual(packet.dynamic_symbol_name(data, 0), b'memcpy')
            self.assertEqual(packet.frame([{'start': 0, 'end': 16}], 5), (0, 16))
            self.assertEqual(packet.text(data), (0, code))
            self.assertEqual(packet.slot_calls(data, 0x200), [7])
            self.assertTrue(packet.accepted(60.0))
            self.assertFalse(packet.accepted(-1.0))
            for fn, args in ((packet.read_va, (bytearray(data), 5, 2)),
                             (packet.read_va, (data, 5.0, 2)),
                             (packet.read_va, (data, 5, True)),
                             (packet.rip_target, (data, 0, bytearray(b'\xe8'), 5)),
                             (packet.rip_target, (data, 0, b'\xe8', 5.0)),
                             (packet.fixed, (data, 5.0, '9090')),
                             (packet.fixed, (data, 5, HexStr('9090'))),
                             (packet.relocations, (bytearray(data),)),
                             (packet.dynamic_symbol_name, (bytearray(data), 0)),
                             (packet.dynamic_symbol_name, (data, True)),
                             (packet.frame, ([{'start': 0, 'end': 16}], 5.0)),
                             (packet.text, (bytearray(data),)),
                             (packet.slot_calls, (bytearray(data), 0x200)),
                             (packet.slot_calls, (data, float(0x200))),
                             (packet.accepted, (60,)),
                             (packet.accepted, (True,))):
                with self.assertRaises(ValueError):
                    fn(*args)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))



class ExactTypeControls_pr13217(unittest.TestCase):
    def test_read_rip_fixed_reloc_dyn_frame_text_slot_accepted_render_exact(self):
        import struct
        from unittest import mock
        class HexStr(str):
            pass
        class ResultDict(dict):
            pass
        code = (b'\xe8' + struct.pack('<i', 0x100 - 5) + b'\x90\x90'
                + b'\xff\x15' + struct.pack('<i', 0x200 - 13))
        data = code + struct.pack('<I', 1) + b'\x00' * 20 + b'\x00memcpy\x00'
        secs = [{'type': 1, 'address': 0, 'size': len(code), 'offset': 0, 'name': '.text'},
                {'type': 11, 'address': 4096, 'size': 24, 'offset': len(code), 'name': '.dynsym'},
                {'type': 3, 'address': 8192, 'size': 8, 'offset': len(code) + 24, 'name': '.dynstr'}]

        with mock.patch.object(packet, 'sections', lambda data: secs):
            self.assertEqual(packet.read_va(data, 5, 2), (5, b'\x90\x90'))
            self.assertEqual(packet.rip_target(data, 0, b'\xe8', 5), 0x100)
            self.assertIsNone(packet.fixed(data, 5, '9090'))
            self.assertEqual(packet.relocations(data), ({}, {}))
            self.assertEqual(packet.dynamic_symbol_name(data, 0), b'memcpy')
            self.assertEqual(packet.frame([{'start': 0, 'end': 16}], 5), (0, 16))
            self.assertEqual(packet.text(data), (0, code))
            self.assertEqual(packet.slot_calls(data, 0x200), [7])
            self.assertTrue(packet.accepted(60.0))
            self.assertFalse(packet.accepted(-1.0))
            for fn, args in ((packet.read_va, (bytearray(data), 5, 2)),
                             (packet.read_va, (data, 5.0, 2)),
                             (packet.read_va, (data, 5, True)),
                             (packet.rip_target, (data, 0, bytearray(b'\xe8'), 5)),
                             (packet.rip_target, (data, 0, b'\xe8', 5.0)),
                             (packet.fixed, (data, 5.0, '9090')),
                             (packet.fixed, (data, 5, HexStr('9090'))),
                             (packet.relocations, (bytearray(data),)),
                             (packet.dynamic_symbol_name, (bytearray(data), 0)),
                             (packet.dynamic_symbol_name, (data, True)),
                             (packet.frame, ([{'start': 0, 'end': 16}], 5.0)),
                             (packet.text, (bytearray(data),)),
                             (packet.slot_calls, (bytearray(data), 0x200)),
                             (packet.slot_calls, (data, float(0x200))),
                             (packet.accepted, (60,)),
                             (packet.accepted, (True,))):
                with self.assertRaises(ValueError):
                    fn(*args)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))


    def test_frame_rip_refs_location_bind_exact(self):
        from unittest import mock
        class FdesList(list):
            pass
        class ResultDict(dict):
            pass
        data = bytes(64)
        secs = [{'type': 1, 'address': 0, 'size': len(data), 'offset': 0, 'name': '.text'}]
        with mock.patch.object(packet, 'sections', lambda data: secs):
            self.assertEqual(packet.rip_refs(data, 0, 16), [])
        self.assertEqual(packet.frame([{'start': 0, 'end': 16}], 5), (0, 16))
        for fn, args in ((packet.frame, (FdesList([{'start': 0, 'end': 16}]), 5)),
                         (packet.frame, ([ResultDict(start=0, end=16)], 5)),
                         (packet.rip_refs, (bytearray(data), 0, 16)),
                         (packet.rip_refs, (data, True, 16)),
                         (packet.rip_refs, (data, 0, 16.0)),
                         (packet.location, (bytearray(data), 0)),
                         (packet.location, (data, True)),
                         (packet.bind, (bytearray(data), [])),
                         (packet.bind, (data, FdesList()))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)


class RenderExactEvidenceTest(unittest.TestCase):
    def test_nested_fabricated_and_cyclic_evidence_refuses(self):
        # Only the top-level dict was exact-checked: nested floats,
        # tuples, bytes and non-text keys were emitted as evidence,
        # and cyclic exact containers reached json.dumps. Exact
        # acyclic evidence (including a shared sub-record) renders
        # the same.
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        shared = {'x': 1}
        self.assertEqual(
            packet.render({'a': shared, 'b': shared}),
            b'{\n  "a": {\n    "x": 1\n  },\n  "b": {\n    "x": 1\n  }\n}\n')
        for bad in ({'a': 1.5}, {'a': (1,)}, {'a': b'x'}, {1: 'a'},
                    {'a': [{'b': 1.5}]}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                packet.render(bad)
        cyclic = {}
        cyclic['self'] = cyclic
        with self.assertRaises(ValueError):
            packet.render(cyclic)
        loop = []
        loop.append(loop)
        with self.assertRaises(ValueError):
            packet.render({'a': loop})


class AbciStepObserverFlushSurrogateRenderTest(unittest.TestCase):
    def test_render_refuses_surrogate_text(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 instead of refusing.
        self.assertEqual(packet.render({'a': 'x'}), b'{\n  "a": "x"\n}\n')
        for bad in ({'a': '\ud800'}, {'\ud800': 1}, {'a': ['\udfff']}):
            with self.assertRaises(ValueError):
                packet.render(bad)


class NativeWidthBoundsTest(unittest.TestCase):
    def test_qword_and_index_bounds_refuse(self):
        # Exact-type gates existed, but widths did not: a negative
        # read size sliced to b'', an empty/spaced fixed expect
        # passed, disp widths 0/3 raised struct.error, a negative
        # dynsym index read before .dynsym, bool/float FDE bounds
        # were returned as a frame, and negative/inverted census
        # ranges silently returned []. Valid controls are unchanged.
        from unittest import mock
        code = (b'\xe8' + struct.pack('<i', 0x100 - 5) + b'\x90\x90'
                + b'\xff\x15' + struct.pack('<i', 0x200 - 13))
        data = code + struct.pack('<I', 1) + b'\x00' * 20 + b'\x00memcpy\x00'
        secs = [{'type': 1, 'address': 0, 'size': len(code), 'offset': 0, 'name': '.text'},
                {'type': 11, 'address': 4096, 'size': 24, 'offset': len(code), 'name': '.dynsym'},
                {'type': 3, 'address': 8192, 'size': 8, 'offset': len(code) + 24, 'name': '.dynstr'}]
        with mock.patch.object(packet, 'sections', lambda data: secs):
            self.assertEqual(packet.read_va(data, 5, 2), (5, b'\x90\x90'))
            self.assertEqual(packet.rip_target(data, 0, b'\xe8', 5), 0x100)
            self.assertIsNone(packet.fixed(data, 5, '9090'))
            self.assertEqual(packet.dynamic_symbol_name(data, 0), b'memcpy')
            self.assertEqual(packet.frame([{'start': 0, 'end': 16}], 5), (0, 16))
            self.assertEqual(packet.slot_calls(data, 0x200), [7])
            for fn, args in ((packet.read_va, (data, 5, -1)),
                             (packet.read_va, (data, 1 << 64, 0)),
                             (packet.fixed, (data, 5, '')),
                             (packet.fixed, (data, 5, '90 90')),
                             (packet.rip_target, (data, 0, b'\xe8', 4)),
                             (packet.rip_target, (data, 0, b'\xe8', 1)),
                             (packet.rip_target, (data, 0, b'', 4)),
                             (packet.dynamic_symbol_name, (data, -1)),
                             (packet.dynamic_symbol_name, (data, 1)),
                             (packet.dynamic_symbol_name, (data, 10 ** 9)),
                             (packet.frame, ([{'start': True, 'end': 16.0}], 5)),
                             (packet.frame, ([{'start': 16, 'end': 0}], 5)),
                             (packet.frame, ([{'start': 0, 'end': 16}], -1)),
                             (packet.rip_refs, (data, 16, 0)),
                             (packet.rip_refs, (data, -10, 16)),
                             (packet.slot_calls, (data, -1)),
                             (packet.slot_calls, (data, 1 << 64))):
                with self.assertRaises(ValueError):
                    fn(*args)


if __name__ == '__main__':
    unittest.main()
