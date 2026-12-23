"""Node #115 shared value observer catalogue: constructor names and record callers. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
import abci_step_observer_catalogue_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-step-observer-catalogue-115/evidence.json'


class AbciStepObserverCatalogueTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_constructor_catalogue(self):
        ctor = self.result['constructor']
        self.assertEqual(ctor['calls'], 35)
        self.assertEqual(ctor['by_kind'], {'formatted': 24, 'passed': 2, 'static': 9})
        self.assertEqual(ctor['names']['profiled_mutex/{}/acquire_all'], 8)
        self.assertEqual(ctor['names']['profiled_mutex/{}/compute/{}'], 4)
        self.assertEqual(ctor['names']['bucket_guard/{}'], 4)
        self.assertEqual(ctor['names']['vote_abci_digest'], 1)
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_record_catalogue(self):
        rec = self.result['record']
        self.assertEqual(rec['calls'], 68)
        self.assertEqual(rec['with_getter'], 52)
        self.assertEqual(rec['getters']['0x51eaff0'], 30)
        self.assertEqual(rec['location_files']['base/src/bucket_guard.rs'], 50)
        lines = {(s['location']['line'], s['location']['column'])
                 for s in rec['sites'] if s.get('location', {}).get('file') == 'base/src/bucket_guard.rs'}
        self.assertEqual(lines, {(118, 21)})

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

    def test_static_name_byte_rejected(self):
        # "vote_abci_digest" -> "wote_abci_digest"
        self._rejects(self._patch(0x456200, b'w'))

    def test_static_name_length_rejected(self):
        # mov ecx, 29 -> mov ecx, 28 at the tokio_spawn_forever_scheduled site
        self._rejects(self._patch(0x15d86d1 + 1, b'\x1c'))

    def test_template_byte_rejected(self):
        # bucket_guard/{} template: first literal byte changes
        self._rejects(self._patch(0x43bb25 + 1, b'B'))

    def test_format_call_rejected(self):
        # format call at 0x26d46e1 points one slot later
        disp = struct.unpack('<i', packet.read_va(self.data, 0x26d46e1 + 2, 4)[1])[0]
        self._rejects(self._patch(0x26d46e1 + 2, struct.pack('<i', disp + 8)))

    def test_constructor_call_removed_rejected(self):
        # the vote_abci_digest constructor call becomes a 6-byte nop: census shrinks
        self._rejects(self._patch(0x5a6c496, b'\x66\x0f\x1f\x44\x00\x00'))

    def test_esi_value_rejected(self):
        # mov esi, 1 -> mov esi, 2 at the tokio_spawn_forever_scheduled site
        self._rejects(self._patch(0x15d86d9 + 1, b'\x02'))

    def test_getter_target_rejected(self):
        # first bucket_guard getter call moves by 16 bytes
        disp = struct.unpack('<i', packet.read_va(self.data, 0x2bdf7e9 + 1, 4)[1])[0]
        self._rejects(self._patch(0x2bdf7e9 + 1, struct.pack('<i', disp + 16)))

    def test_location_line_rejected(self):
        # the shared bucket_guard Location line 118 -> 119
        target = packet.rip_target(self.data, 0x2bdf7ee, b'\x48\x8d\x15', 7)
        self._rejects(self._patch(target + 16, struct.pack('<I', 119)))

    def test_rdi_source_rejected(self):
        # mov rdi, rax -> mov rdi, rcx at a getter site
        self._rejects(self._patch(0x2bdf7fa, bytes.fromhex('4889cf')))

    def test_constructor_slot_relocation_rejected(self):
        for sec in packet.sections(self.data):
            if sec['type'] != 4:
                continue
            for i in range(sec['size'] // 24):
                off = sec['offset'] + i * 24
                va, info, addend = struct.unpack_from('<QQq', self.data, off)
                if va == packet.CTOR_SLOT:
                    broken = bytearray(self.data)
                    struct.pack_into('<q', broken, off + 16, addend + 1)
                    self._rejects(bytes(broken))
                    return
        self.fail('constructor slot relocation not found')

    def test_wrong_digest_rejected(self):
        broken = bytearray(self.data)
        broken[-1] ^= 1
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'hl-node'
            path.write_bytes(bytes(broken))
            with self.assertRaises(Exception):
                packet.generate(binary=path, output=Path(tmp) / 'out')



class ExactTypeControls(unittest.TestCase):
    def test_read_rip_addends_frame_slot_template_esi_location_render_exact(self):
        import struct
        from unittest import mock
        class HexStr(str):
            pass
        class ResultDict(dict):
            pass
        code = (b'\xe8' + struct.pack('<i', 0x100 - 5) + b'\x90\x90'
                + b'\xff\x15' + struct.pack('<i', 0x200 - 13))
        data = code + b'\x00' * 300
        secs = [{'type': 1, 'address': 0, 'size': len(data), 'offset': 0, 'name': '.text'}]

        template = b'\x03abc\xc0\x02xy\x00' + b'\x00' * 300
        esi = b'\xbe\x2a\x00\x00\x00' + b'\x00' * 300
        loc = bytearray(400)
        loc[0:5] = b'a.txt'
        struct.pack_into('<QII', loc, 24, 5, 10, 3)
        with mock.patch.object(packet, 'sections', lambda data: secs):
            self.assertEqual(packet.read_va(data, 5, 2), (5, b'\x90\x90'))
            self.assertEqual(packet.rip_target(data, 0, b'\xe8', 5), 0x100)

            self.assertEqual(packet.relative_addends(data), {})
            self.assertEqual(packet.frame([{'start': 0, 'end': 16}], 5), (0, 16))
            self.assertEqual(packet.slot_calls(data, 0x200), [7])
            self.assertEqual(packet.decode_template(template, 0), ('abc{}xy', template[:9]))
            self.assertTrue(packet.esi_ok(esi, 0, 42))
            self.assertEqual(packet.location(bytes(loc), {16: 0}, 16), ('a.txt', 10, 3))
            for fn, args in (
                             (packet.read_va, (bytearray(data), 5, 2)),
                             (packet.read_va, (data, 5.0, 2)),
                             (packet.read_va, (data, 5, True)),
                             (packet.rip_target, (data, 0, bytearray(b'\xe8'), 5)),
                             (packet.rip_target, (data, 0, b'\xe8', 5.0)),

                             (packet.relative_addends, (bytearray(data),)),
                             (packet.frame, ([{'start': 0, 'end': 16}], 5.0)),
                             (packet.slot_calls, (bytearray(data), 0x200)),
                             (packet.slot_calls, (data, float(0x200))),
                             (packet.decode_template, (bytearray(template), 0)),
                             (packet.decode_template, (template, 0.0)),
                             (packet.esi_ok, (bytearray(esi), 0, 42)),
                             (packet.esi_ok, (esi, 0, 42.0)),
                             (packet.esi_ok, (esi, 0.0, 42)),
                             (packet.location, (bytearray(loc), {16: 0}, 16)),
                             (packet.location, (bytes(loc), ResultDict({16: 0}), 16)),
                             (packet.location, (bytes(loc), {16: 0}, 16.0))):
                with self.assertRaises(ValueError):
                    fn(*args)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))



class ExactTypeControls_pr13209(unittest.TestCase):
    def test_read_rip_addends_frame_slot_template_esi_location_render_exact(self):
        import struct
        from unittest import mock
        class HexStr(str):
            pass
        class ResultDict(dict):
            pass
        code = (b'\xe8' + struct.pack('<i', 0x100 - 5) + b'\x90\x90'
                + b'\xff\x15' + struct.pack('<i', 0x200 - 13))
        data = code + b'\x00' * 300
        secs = [{'type': 1, 'address': 0, 'size': len(data), 'offset': 0, 'name': '.text'}]

        template = b'\x03abc\xc0\x02xy\x00' + b'\x00' * 300
        esi = b'\xbe\x2a\x00\x00\x00' + b'\x00' * 300
        loc = bytearray(400)
        loc[0:5] = b'a.txt'
        struct.pack_into('<QII', loc, 24, 5, 10, 3)
        with mock.patch.object(packet, 'sections', lambda data: secs):
            self.assertEqual(packet.read_va(data, 5, 2), (5, b'\x90\x90'))
            self.assertEqual(packet.rip_target(data, 0, b'\xe8', 5), 0x100)

            self.assertEqual(packet.relative_addends(data), {})
            self.assertEqual(packet.frame([{'start': 0, 'end': 16}], 5), (0, 16))
            self.assertEqual(packet.slot_calls(data, 0x200), [7])
            self.assertEqual(packet.decode_template(template, 0), ('abc{}xy', template[:9]))
            self.assertTrue(packet.esi_ok(esi, 0, 42))
            self.assertEqual(packet.location(bytes(loc), {16: 0}, 16), ('a.txt', 10, 3))
            for fn, args in (
                             (packet.read_va, (bytearray(data), 5, 2)),
                             (packet.read_va, (data, 5.0, 2)),
                             (packet.read_va, (data, 5, True)),
                             (packet.rip_target, (data, 0, bytearray(b'\xe8'), 5)),
                             (packet.rip_target, (data, 0, b'\xe8', 5.0)),

                             (packet.relative_addends, (bytearray(data),)),
                             (packet.frame, ([{'start': 0, 'end': 16}], 5.0)),
                             (packet.slot_calls, (bytearray(data), 0x200)),
                             (packet.slot_calls, (data, float(0x200))),
                             (packet.decode_template, (bytearray(template), 0)),
                             (packet.decode_template, (template, 0.0)),
                             (packet.esi_ok, (bytearray(esi), 0, 42)),
                             (packet.esi_ok, (esi, 0, 42.0)),
                             (packet.esi_ok, (esi, 0.0, 42)),
                             (packet.location, (bytearray(loc), {16: 0}, 16)),
                             (packet.location, (bytes(loc), ResultDict({16: 0}), 16)),
                             (packet.location, (bytes(loc), {16: 0}, 16.0))):
                with self.assertRaises(ValueError):
                    fn(*args)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))


    def test_frame_bind_exact(self):
        class FdesList(list):
            pass
        class ResultDict(dict):
            pass
        self.assertEqual(packet.frame([{'start': 0, 'end': 16}], 5), (0, 16))
        for fn, args in ((packet.frame, (FdesList([{'start': 0, 'end': 16}]), 5)),
                         (packet.frame, ([ResultDict(start=0, end=16)], 5)),
                         (packet.bind, (bytearray(64), [])),
                         (packet.bind, (bytes(64), FdesList()))):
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


class AbciStepObserverCatalogueSurrogateRenderTest(unittest.TestCase):
    def test_render_refuses_surrogate_text(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 instead of refusing.
        self.assertEqual(packet.render({'a': 'x'}), b'{\n  "a": "x"\n}\n')
        for bad in ({'a': '\ud800'}, {'\ud800': 1}, {'a': ['\udfff']}):
            with self.assertRaises(ValueError):
                packet.render(bad)


class NativeWidthRangeTest(unittest.TestCase):
    def test_native_width_and_range_refuse(self):
        # Exact types were already required, but native width/sign/
        # range were not: a negative read size sliced backwards, an
        # out-of-qword slot silently censused empty, an over-dword
        # esi value silently compared unequal, float/bool FDE bounds
        # were returned as the frame, a bool relocation key aliased
        # va 1, a short rip length leaked struct.error, a negative
        # rip target was returned, and a truncated template leaked
        # IndexError.  Valid controls are unchanged.
        import struct
        from unittest import mock
        code = (b'\xe8' + struct.pack('<i', 0x100 - 5) + b'\x90\x90'
                + b'\xff\x15' + struct.pack('<i', 0x200 - 13))
        data = code + b'\x00' * 300
        secs = [{'type': 1, 'address': 0, 'size': len(data), 'offset': 0,
                 'name': '.text'}]
        template = b'\x03abc\xc0\x02xy\x00' + b'\x00' * 300
        esi = b'\xbe\x2a\x00\x00\x00' + b'\x00' * 300
        loc = bytearray(400)
        loc[0:5] = b'a.txt'
        struct.pack_into('<QII', loc, 24, 5, 10, 3)
        locneg = bytearray(400)
        locneg[100:105] = b'a.txt'
        struct.pack_into('<QII', locneg, 0, 5, 10, 3)
        neg = b'\xe8' + struct.pack('<i', -100) + b'\x00' * 300
        with mock.patch.object(packet, 'sections', lambda data: secs):
            self.assertEqual(packet.read_va(data, 5, 2), (5, b'\x90\x90'))
            self.assertEqual(packet.read_va(data, 5, 0), (5, b''))
            self.assertEqual(packet.rip_target(data, 0, b'\xe8', 5), 0x100)
            self.assertEqual(packet.frame([{'start': 0, 'end': 16}], 5),
                             (0, 16))
            self.assertEqual(packet.slot_calls(data, 0x200), [7])
            self.assertEqual(packet.decode_template(template, 0),
                             ('abc{}xy', template[:9]))
            self.assertTrue(packet.esi_ok(esi, 0, 42))
            self.assertFalse(packet.esi_ok(esi, 0, 0xffffffff))
            self.assertEqual(packet.location(bytes(loc), {16: 0}, 16),
                             ('a.txt', 10, 3))
            for fn, args in (
                    (packet.read_va, (data, 5, -10)),
                    (packet.read_va, (data, 1 << 64, 0)),
                    (packet.read_va, (data, (1 << 64) - 1, 2)),
                    (packet.rip_target, (data, 0, b'\xe8', 1)),
                    (packet.rip_target, (data, 0, b'', 0)),
                    (packet.rip_target, (neg, 0, b'\xe8', 5)),
                    (packet.frame, ([{'start': 0.0, 'end': 16.0}], 5)),
                    (packet.frame, ([{'start': False, 'end': 16}], 5)),
                    (packet.frame, ([{'start': 0}], 5)),
                    (packet.frame, ([{'start': 0, 'end': 1 << 65}],
                                    (1 << 64) + 5)),
                    (packet.slot_calls, (data, -1)),
                    (packet.slot_calls, (data, 1 << 64)),
                    (packet.esi_ok, (esi, 0, 1 << 32)),
                    (packet.esi_ok, (esi, 0, -1)),
                    (packet.location, (bytes(loc), {True: 0}, 1)),
                    (packet.location, (bytes(locneg), {-8: 100}, -8)),
                    (packet.decode_template,
                     (bytes([0x7f]) + b'a' * 255, 0)),
                    (packet.decode_template, (b'\x01a' * 128, 0))):
                with self.subTest(fn=fn.__name__, args=args[1:]):
                    with self.assertRaises(ValueError):
                        fn(*args)


if __name__ == '__main__':
    unittest.main()
