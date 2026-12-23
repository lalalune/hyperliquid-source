"""Node #115 channel.rs:16:9 forwarders and lu.rs unfold poll sites. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import lu_unfold_channel_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-lu-unfold-channel-115/evidence.json'


class LuUnfoldChannelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_forwarders(self):
        f = self.result['forwarders']
        self.assertEqual(f['0x2e071c0']['builder_calls'], ['0x2af0b57', '0x2cbc15c'])
        self.assertEqual(f['0x2e075f0']['builder_calls'], ['0x2ace102', '0x2ad211e'])
        self.assertEqual(f['0x2e071c0']['box_size'], '0x118')
        self.assertIn('{}_forwarder', f['task_name_template'])
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_unfold_and_sleep_census(self):
        self.assertEqual([c[1] for c in self.result['unfold']['direct_calls']],
                         ['0x2cdca20', '0x2cdca20', '0x2ce0de0', '0x2ce0de0'])
        self.assertEqual(len(self.result['sleep_calls']), 4)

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

    def test_capacity_rejected(self):
        # mov ecx, 5000 -> 5001
        self._rejects(self._patch(0x2e06e6e + 1, b'\x89'))

    def test_box_size_rejected(self):
        # mov edi, 0x118 -> 0x110
        self._rejects(self._patch(0x2e06ffd + 1, b'\x10'))

    def test_vtable_size_rejected(self):
        # vtable 0x6451ad8 size 0x118 -> 0x110
        self._rejects(self._patch(packet.VT_118 + 8, b'\x10'))

    def test_template_rejected(self):
        # {}_forwarder -> {}_Forwarder
        self._rejects(self._patch(packet.TEMPLATE[0] + 3, b'F'))

    def test_name_flag_rejected(self):
        # mov ecx, 1 -> 0 at the first client block or tx call
        self._rejects(self._patch(0x2af0b52 + 1, b'\x00'))

    def test_payload_offset_rejected(self):
        # movupd [rbx+0x108] -> [rbx+0x100] in the store
        self._rejects(self._patch(0x2e0742b + 4, b'\x00'))

    def test_max_rejected(self):
        # maxsd -> minsd
        self._rejects(self._patch(0x2e074ba + 2, b'\x5d'))

    def test_location_line_rejected(self):
        # channel.rs:20:33 -> 21:33
        self._rejects(self._patch(packet.LOC_20 + 16, b'\x15'))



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
        _frame = packet.frames([{'start': 0x1000, 'end': 0x1010}])
        self.assertEqual(_frame(0x1008), 0x1000)
        for fn, args in ((packet.read_va, (Blob(b''), 0, 0)),
                         (packet.read_va, (b'', Va(0), 0)),
                         (packet.read_va, (b'', 0, Va(0))),
                         (packet.target, (Blob(b''), 0, 'e8')),
                         (packet.target, (b'', Va(0), 'e8')),
                         (packet.target, (b'', 0, Text('e8'))),
                         (packet.relative_relocations, (Blob(b''),)),
                         (packet.relative_relocations, (bytearray(b''),)),
                         (packet.text, (Blob(b''),)),
                         (packet.census, (Blob(b''), 0, 'e8')),
                         (packet.census, (b'', Va(0), 'e8')),
                         (packet.census, (b'', 0, Text('e8'))),
                         (packet.location, (Blob(b''), 0)),
                         (packet.location, (b'', Va(0))),
                         (packet.frames, (Keys([]),)),
                         (packet.vtable, (Blob(b''), {}, 0)),
                         (packet.vtable, (b'', Map(), 0)),
                         (packet.vtable, (b'', {}, Va(0))),
                         (packet.bind, (Blob(b''), [])),
                         (packet.bind, (b'', Keys([]))),
                         (packet.render, (Map(),))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)

    def test_negative_size_and_unknown_kind_refused(self):
        # A negative size used to pass containment and slice back
        # almost the whole image; ff15 silently got a lea census.
        for fn, args in ((packet.read_va, (b'', 0x1000, -1)),
                         (packet.read_va, (b'', -1, 4)),
                         (packet.target, (b'', 0x1000, 'bogus')),
                         (packet.census, (b'', 0x1000, 'ff15')),
                         (packet.census, (b'', 0x1000, 'bogus')),
                         (packet.census, (b'', 0x1000, 'E8'))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)


    def test_respelled_fde_fields_refuse(self):
        # A str-subclass key hash-equal to 'start'/'end' in an
        # fde record supplied that field to frames() through
        # dict lookup. Exact stored keys behave the same, and
        # a non-candidate record's respelled 'end' stays unread.
        class Resp(str):
            pass

        def respell(record, field):
            record = dict(record)
            record[Resp(field)] = record.pop(field)
            return record

        good = [{'start': 0x1000, 'end': 0x1010}, {'start': 0x9000, 'end': 0xA000}]
        self.assertEqual(packet.frames(good)(0x1008), 0x1000)
        with self.assertRaises(ValueError):
            packet.frames([respell(good[0], 'start'), good[1]])
        with self.assertRaises(ValueError):
            packet.frames([respell(good[0], 'end'), good[1]])(0x1008)
        self.assertEqual(packet.frames([good[0], respell(good[1], 'end')])(0x1008), 0x1000)


class LuUnfoldChannelRenderExactTest(unittest.TestCase):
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


if __name__ == '__main__':
    unittest.main()
