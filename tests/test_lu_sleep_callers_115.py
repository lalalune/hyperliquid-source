"""Node #115 lu.rs sleep helper callers and the info handler's packed fields. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import lu_sleep_callers_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-lu-sleep-callers-115/evidence.json'


class LuSleepCallersTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_census(self):
        self.assertEqual([c['fn'] for c in self.result['outer_calls']],
                         ['0x2cf08b0', '0x2e071c0', '0x2e075f0', '0x2e3ed10'])
        self.assertEqual(self.result['inner_calls'], [['0x2cf0986', '0x2cf08b0'], ['0x2d4f7de', '0x2d4f790']])
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_seconds_model(self):
        self.assertEqual(self.result['seconds_model_samples'],
                         {'(1, 500000000)': 1.5, '(0, 0)': 0.0, '(-1, 0)': 0.0, '(2**62, 0)': float(2 ** 62)})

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

    def test_extra_call_rejected(self):
        # turn the handler's call into a call one byte later: census changes
        self._rejects(self._patch(0x2e3fd8f + 1, struct.pack('<i', struct.unpack('<i', bytes.fromhex('fcf9f0ff'))[0] + 1)))

    def test_toggle_rejected(self):
        # xor al, 1 -> xor al, 0
        self._rejects(self._patch(0x2cf095d + 1, b'\x00'))

    def test_zero_check_branch_rejected(self):
        # je -> jne on byte [rbx+0x30]
        self._rejects(self._patch(0x2cf0976, b'\x75'))

    def test_clamp_rejected(self):
        # maxsd -> minsd
        self._rejects(self._patch(0x2e074ba + 2, b'\x5d'))

    def test_nanos_constant_rejected(self):
        self._rejects(self._patch(packet.NANOS, struct.pack('<d', 1e6)))

    def test_constant_seconds_rejected(self):
        # 0.014 -> another f64
        self._rejects(self._patch(0x2e3fd6f + 2, b'\x00'))

    def test_record_tag_rejected(self):
        # mov byte [rbx+0x6c9], 2 -> 3
        self._rejects(self._patch(0x2e3f7db + 6, b'\x03'))

    def test_location_rejected(self):
        # channel.rs:16:9 -> 17:9
        self._rejects(self._patch(0x6451af8 + 16, b'\x11'))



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
        class Buf(bytearray):
            pass
        self.assertEqual(packet.render({'b': 1, 'a': 2}), b'{\n  "a": 2,\n  "b": 1\n}\n')
        self.assertEqual(packet.seconds_model(1, 500000000), 1.5)
        self.assertEqual(packet.seconds_model(-1, 0), 0.0)
        _frame = packet.frame_starts([{'start': 0x1000, 'end': 0x1010}])
        self.assertEqual(_frame(0x1008), (0x1000, 0x1010))
        for fn, args in ((packet.read_va, (Blob(b''), 0, 0)),
                         (packet.read_va, (b'', Va(0), 0)),
                         (packet.fixed, (Blob(b''), 0, '')),
                         (packet.fixed, (b'', 0, Text(''))),
                         (packet.rip_target, (b'', 0, Blob(b''), 0)),
                         (packet.relative_relocations, (Blob(b''),)),
                         (packet.text, (bytearray(b''),)),
                         (packet.slot_calls, (Blob(b''), 0)),
                         (packet.slot_calls, (b'', Va(0))),
                         (packet.frame_starts, (Keys([]),)),
                         (packet.rel32_calls, (Blob(b''), 0)),
                         (packet.rel32_calls, (b'', Va(0))),
                         (packet.location, (Blob(b''), {}, 0)),
                         (packet.location, (b'', Map(), 0)),
                         (packet.location, (b'', {}, Va(0))),
                         (packet.seconds_model, (Va(1), 0)),
                         (packet.seconds_model, (1, Va(0))),
                         (packet.seconds_model, (True, 0)),
                         (packet.bind, (Blob(b''), [])),
                         (packet.bind, (b'', Keys([]))),
                         (packet.render, (Map(),))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)


    def test_respelled_fde_fields_refuse(self):
        # A str-subclass key hash-equal to 'start'/'end' in an
        # fde record supplied that field to frame_starts()
        # through dict lookup. Exact stored keys behave the
        # same, and a non-candidate record's respelled 'end'
        # stays unread.
        class Resp(str):
            pass

        def respell(record, field):
            record = dict(record)
            record[Resp(field)] = record.pop(field)
            return record

        good = [{'start': 0x1000, 'end': 0x1010}, {'start': 0x9000, 'end': 0xA000}]
        self.assertEqual(packet.frame_starts(good)(0x1008), (0x1000, 0x1010))
        with self.assertRaises(ValueError):
            packet.frame_starts([respell(good[0], 'start'), good[1]])
        with self.assertRaises(ValueError):
            packet.frame_starts([respell(good[0], 'end'), good[1]])(0x1008)
        self.assertEqual(packet.frame_starts([good[0], respell(good[1], 'end')])(0x1008),
                         (0x1000, 0x1010))


class LuSleepCallersRenderExactTest(unittest.TestCase):
    def test_render_requires_exact_nested_evidence(self):
        # Only the top-level dict was exact-checked: fabricated
        # nested values rendered as if they were bind evidence.
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        self.assertEqual(packet.render({'a': 1.5}), b'{\n  "a": 1.5\n}\n')
        shared = {'x': 1}
        self.assertEqual(
            packet.render({'a': shared, 'b': shared}),
            b'{\n  "a": {\n    "x": 1\n  },\n  "b": {\n    "x": 1\n  }\n}\n')
        for bad in ({'a': (1,)}, {1: 'a'}, {'a': b'x'},
                    {'a': float('nan')}, {'a': float('inf')}):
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


if __name__ == '__main__':
    unittest.main()
