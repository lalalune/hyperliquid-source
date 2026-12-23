"""Node #115 shared value observer: 30-second window, constructor and x50 flag. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
import abci_step_observer_window_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-step-observer-window-115/evidence.json'


class AbciStepObserverWindow115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_window_shape(self):
        win = self.result['observer_window']
        self.assertEqual(win['window']['start_va'], '0x15478e8')
        self.assertEqual(win['deadline']['on_failure']['tuple'], [2147473118, 86399, 999999999])
        self.assertEqual(win['mean']['epsilon']['value'], -1e-15)
        tests = win['deadline']['range_tests']
        self.assertEqual(tests['test_2']['kept_half_open_interval'][1], 86400 * 2 ** 31)
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_constructor_and_flag(self):
        ctor = self.result['constructor']
        self.assertEqual(ctor['fde'], {'start_va': '0x1548bb0', 'end_va': '0x1548f3d'})
        self.assertEqual(ctor['initial']['+0x220']['value'], 30.0)
        self.assertEqual(ctor['initial']['+0x1f8'], 2000)
        self.assertEqual(ctor['initial']['+0x25c'], 0)
        self.assertEqual(ctor['slot']['slot_calls'], 35)
        self.assertEqual(ctor['slot']['direct_calls'], 0)
        flag = self.result['flag_25c']
        self.assertEqual(len(flag['set_to_1_after_constructor']), 5)
        self.assertEqual(len(flag['byte_store_census']), 8)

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

    def test_window_length_rejected(self):
        # movabs rax, 30.0 -> 31.0 (0x403f000000000000)
        self._rejects(self._patch(0x1548de2 + 8, b'\x3f'))

    def test_sample_limit_rejected(self):
        # +0x1f8 = 2000 -> 2001
        self._rejects(self._patch(0x1548d56 + 7, b'\xd1'))

    def test_constructor_flag_value_rejected(self):
        # +0x25c = 0 -> 1
        self._rejects(self._patch(0x1548e0a + 7, b'\x01'))

    def test_strict_compare_rejected(self):
        # jb ROLLOVER -> jbe (deadline equal to now would roll over)
        self._rejects(self._patch(0x1547a74, b'\x76'))

    def test_rollover_start_offset_rejected(self):
        # mov [rbx+0x228], edi -> mov [rbx+0x220], edi
        self._rejects(self._patch(0x1547a87 + 2, b'\x20'))

    def test_vector_reset_rejected(self):
        # +0x68 = 8 -> 16
        self._rejects(self._patch(0x1547ad0 + 4, b'\x10'))

    def test_mean_divide_rejected(self):
        # divsd -> mulsd
        self._rejects(self._patch(0x1547b81 + 2, b'\x59'))

    def test_max_tuple_rejected(self):
        self._rejects(self._patch(packet.MAX_TUPLE + 4, struct.pack('<I', 86398)))

    def test_flag_setter_value_rejected(self):
        # the first setter writes 1 -> 2
        self._rejects(self._patch(0x16eeeca + 7, b'\x02'))

    def test_extra_flag_store_rejected(self):
        pad = packet.OBSERVER_END
        _, run = packet.read_va(self.data, pad, 8)
        if run != b'\xcc' * 8:
            self.skipTest('no int3 padding after the observer FDE')
        # mov byte [r14+0x25c], 1 in the padding
        self._rejects(self._patch(pad, bytes.fromhex('41c6865c02000001')))

    def test_extra_constructor_call_rejected(self):
        pad = packet.OBSERVER_END
        _, run = packet.read_va(self.data, pad, 6)
        if run != b'\xcc' * 6:
            self.skipTest('no int3 padding after the observer FDE')
        disp = packet.CTOR_SLOT - (pad + 6)
        self._rejects(self._patch(pad, b'\xff\x15' + struct.pack('<i', disp)))



class ExactTypeControls(unittest.TestCase):
    def test_read_rip_fixed_census_byte_stores_require_exact_types(self):
        import struct
        from unittest import mock
        class HexStr(str):
            pass
        data = (b'\xe8' + struct.pack('<i', 0x100 - 5) + b'\x90\x90'
                + b'\xff\x15' + struct.pack('<i', 0x200 - 13))
        store = b'\xc6\x80\x5c\x02\x00\x00\x01'
        secs = lambda raw: [{'type': 1, 'address': 0, 'size': len(raw),
                             'offset': 0, 'name': '.text'}]
        with mock.patch.object(packet, 'sections', secs):
            self.assertEqual(packet.read_va(data, 5, 2), (5, b'\x90\x90'))
            self.assertEqual(packet.rip_target(data, 0, b'\xe8', 5), 0x100)
            self.assertIsNone(packet.fixed(data, 5, '9090'))
            self.assertEqual(packet.text(data), (0, data))
            self.assertEqual(packet.census(data, 0x100, 0x200),
                             ([(0, 'e8')], [(7, 'ff15')]))
            self.assertEqual(packet.byte_stores(store, 0x25c), [0])
            for fn, args in ((packet.read_va, (bytearray(data), 5, 2)),
                             (packet.read_va, (data, 5.0, 2)),
                             (packet.read_va, (data, 5, True)),
                             (packet.rip_target, (data, 0, bytearray(b'\xe8'), 5)),
                             (packet.rip_target, (data, 0, b'\xe8', 5.0)),
                             (packet.fixed, (data, 5.0, '9090')),
                             (packet.fixed, (data, 5, HexStr('9090'))),
                             (packet.text, (bytearray(data),)),
                             (packet.census, (bytearray(data), 0x100, 0x200)),
                             (packet.census, (data, float(0x100), 0x200)),
                             (packet.census, (data, 0x100, float(0x200))),
                             (packet.byte_stores, (bytearray(store), 0x25c)),
                             (packet.byte_stores, (store, True))):
                with self.assertRaises(ValueError):
                    fn(*args)


class FrameBindRenderExactTypeControls(unittest.TestCase):
    def test_relocations_frame_bind_render_exact(self):
        from unittest import mock
        class FdesList(list):
            pass
        class ResultDict(dict):
            pass
        data = bytes(64)
        with mock.patch.object(packet, 'sections', lambda data: []):
            self.assertEqual(packet.relocations(data), [])
        self.assertEqual(packet.frame([{'start': 0, 'end': 16}], 5), (0, 16))
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        for fn, args in ((packet.relocations, (bytearray(data),)),
                         (packet.frame, (FdesList([{'start': 0, 'end': 16}]), 5)),
                         (packet.frame, ([ResultDict(start=0, end=16)], 5)),
                         (packet.frame, ([{'start': True, 'end': 16}], 5)),
                         (packet.frame, ([{'start': 0, 'end': 16}], 5.0)),
                         (packet.bind, (bytearray(data), [])),
                         (packet.bind, (data, FdesList())),
                         (packet.render, (ResultDict(a=1),))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)


class RenderExactEvidenceTest(unittest.TestCase):
    def test_nested_fabricated_and_cyclic_evidence_refuses(self):
        # No exactness check ran: a non-dict top level, nested floats,
        # tuples, bytes and non-text keys were emitted as evidence,
        # and cyclic exact containers reached json.dumps. Exact
        # acyclic evidence (including a shared sub-record) renders
        # the same.
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        shared = {'x': 1}
        self.assertEqual(
            packet.render({'a': shared, 'b': shared}),
            b'{\n  "a": {\n    "x": 1\n  },\n  "b": {\n    "x": 1\n  }\n}\n')
        for bad in ([1], {'a': float('nan')}, {'a': (1,)}, {'a': b'x'}, {1: 'a'},
                    {'a': [{'b': float('inf')}]}):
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


class AbciStepObserverWindowSurrogateRenderTest(unittest.TestCase):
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
