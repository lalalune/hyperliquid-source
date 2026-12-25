"""Node #115 observer line writer 0x14c3370. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
import abci_step_observer_writer_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-step-observer-writer-115/evidence.json'


class AbciStepObserverWriterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_field_order(self):
        names = [f['name'] for f in self.result['serializer']['fields']]
        self.assertEqual(names, ['time', 'total_n', 'total_mean', 'n_buffer', 'work_frac', 'mean', 'med',
                                 'p90', 'p95', 'max', 'std_dev', 'bucket_mean', 'bucket_work_frac',
                                 'bucket_n', 'bucket_n_orig', 'is_subsampled'])
        self.assertEqual(self.result['serializer']['fields'][-1]['record_offset'], '0xa4')
        self.assertEqual(self.result['observer']['flag_record_offset'], '0xa4')
        self.assertEqual(self.result['serializer']['direct_callers'], 1)
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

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

    def test_flag_store_rejected(self):
        # mov byte [rsp+0x17c], r15b -> [rsp+0x17d]
        self._rejects(self._patch(packet.FLAG_STORE + 4, b'\x7d'))

    def test_flag_field_offset_rejected(self):
        # add rbx, 0xa4 -> 0xa5
        self._rejects(self._patch(0x1549221 + 3, b'\xa5'))

    def test_flag_name_rejected(self):
        # is_subsampled -> is_subsampleD
        self._rejects(self._patch(0x466e2a + 12, b'D'))

    def test_field_name_rejected(self):
        # bucket_n_orig -> bucket_n_orih
        self._rejects(self._patch(0x466e1d + 12, b'h'))

    def test_field_offset_rejected(self):
        # lea rcx, [rbx+0x58] (total_mean) -> [rbx+0x60]
        self._rejects(self._patch(0x1548fd6 + 3, b'\x60'))

    def test_field_helper_rejected(self):
        # total_n: call u64 helper -> call f64 helper
        disp = packet.F64[0] - (0x1548fbd + 5)
        self._rejects(self._patch(0x1548fbd, b'\xe8' + struct.pack('<i', disp)))

    def test_newline_rejected(self):
        # mov byte [rbx+rax], 0x0a -> 0x0d
        self._rejects(self._patch(0x14c345a + 3, b'\x0d'))

    def test_null_literal_rejected(self):
        # f64 helper writes 'null' -> 'nulL'
        self._rejects(self._patch(0x159c1d9 + 6, b'L'))

    def test_true_literal_rejected(self):
        # 'true' -> 'truE'
        self._rejects(self._patch(0x159b96a + 6, b'E'))

    def test_open_mode_rejected(self):
        # mode 0o666 -> 0o667
        self._rejects(self._patch(0x14c3976 + 6, b'\xb7'))

    def test_flush_gate_offset_rejected(self):
        # lea rdi, [rbx+0x38] -> [rbx+0x40]
        self._rejects(self._patch(0x14c3838 + 3, b'\x40'))



class ExactTypeControls(unittest.TestCase):
    def test_read_rip_fixed_reloc_dyn_frame_callers_render_exact(self):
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
            self.assertEqual(packet.direct_callers(data, 0x100), [0])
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
                             (packet.direct_callers, (bytearray(data), 0x100)),
                             (packet.direct_callers, (data, float(0x100)))):
                with self.assertRaises(ValueError):
                    fn(*args)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))


class FrameBindExactTypeControls(unittest.TestCase):
    def test_frame_bind_exact(self):
        class FdesList(list):
            pass
        class ResultDict(dict):
            pass
        data = bytes(64)
        self.assertEqual(packet.frame([{'start': 0, 'end': 16}], 5), (0, 16))
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        for fn, args in ((packet.frame, (FdesList([{'start': 0, 'end': 16}]), 5)),
                         (packet.frame, ([ResultDict(start=0, end=16)], 5)),
                         (packet.frame, ([{'start': 0, 'end': True}], 5)),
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


class AbciStepObserverWriterSurrogateRenderTest(unittest.TestCase):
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
