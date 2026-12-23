"""Node #115 ctr flag setter 0x55817e0 and its call site. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import ctr_flag_setter_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-ctr-flag-setter-115/evidence.json'


class CtrFlagSetterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_censuses(self):
        setter = self.result['setter']
        self.assertEqual(setter['direct_calls'], ['0x5583117', '0x55845da', '0x5588e6f', '0x558942a'])
        self.assertEqual(setter['caller_frames'], ['0x5582180', '0x5588d90', '0x55890d0'])
        self.assertEqual(setter['check_calls'], ['0x5581946', '0x5581a37', '0x5581ac0', '0x5581b7d'])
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

    def test_flag_value_rejected(self):
        # mov al, 1 -> mov al, 0
        self._rejects(self._patch(0x5583120 + 1, b'\x00'))

    def test_key_tag_rejected(self):
        # mov qword [rsp+0xb0], 2 -> 3
        self._rejects(self._patch(0x55830e5 + 8, b'\x03'))

    def test_ctr_offset_rejected(self):
        # [r13+0xab0] -> [r13+0xab8]
        self._rejects(self._patch(0x5583288 + 3, b'\xb8'))

    def test_first_check_mode_rejected(self):
        # mov r8d, 3 -> 2
        self._rejects(self._patch(0x558193d + 2, b'\x02'))

    def test_ok_tag_rejected(self):
        # cmp word [rsp+0x30], 0x1a2 -> 0x1a3
        self._rejects(self._patch(0x558194b + 5, b'\xa3'))

    def test_tail_call_rejected(self):
        # call move_token rel32 + 1
        self._rejects(self._patch(0x5581c1c + 1, b'\xf0'))

    def test_move_token_string_rejected(self):
        # "move_token to_spot" -> "move_token to_spoT"
        self._rejects(self._patch(0x432bcb + 18, b'T'))

    def test_location_line_rejected(self):
        # impl_ntl.rs:70 -> 71
        self._rejects(self._patch(0x64a9918 + 16, b'\x47'))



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
        import struct as _s
        data = bytearray(200)
        data[8:24] = _s.pack('<QII', 3, 6, 1)
        data[100:103] = b'abc'
        data = bytes(data)
        # These synthetic addresses index a flat buffer. The packet tests cover ELF mapping.
        with patch.object(packet, 'read_va', lambda buf, va, n: buf[va:va+n]):
            self.assertEqual(packet.location(data, {0: 100}, 0), (b'abc', 6, 1))
        self.assertEqual(packet.render({'b': 1}), b'{\n  "b": 1\n}\n')
        for fn, args in ((packet.location, (Blob(data), {0: 100}, 0)),
                         (packet.location, (data, Map({0: 100}), 0)),
                         (packet.location, (data, {0: 100}, True)),
                         (packet.location, (data, {0: 100}, Va(0))),
                         (packet.bind, (Blob(data), [])),
                         (packet.bind, (data, ())),
                         (packet.bind, (data, Keys([]))),
                         (packet.render, (Map({'b': 1}),)),
                         (packet.render, ([('b', 1)],))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)

    def test_location_exact_qword_rel(self):
        import struct as _s
        data = bytearray(200)
        data[8:24] = _s.pack('<QII', 3, 6, 1)
        data[100:103] = b'abc'
        data = bytes(data)
        with patch.object(packet, 'read_va', lambda buf, va, n: buf[va:va+n]):
            self.assertEqual(packet.location(data, {0: 100}, 0), (b'abc', 6, 1))
            # A float/bool rel key hash-equals the slot va, and a bool,
            # negative or wider-than-qword relocated pointer aliases
            # another address; all must be refused, not resolved.
            for rel, va in (({0.0: 100}, 0), ({True: 100}, 1),
                            ({0: True}, 0), ({0: -100}, 0),
                            ({0: 100 + (1 << 64)}, 0), ({0: 100.0}, 0),
                            ({1 << 64: 100}, 1 << 64), ({-8: 100}, -8)):
                with self.assertRaisesRegex(ValueError, 'exact'):
                    packet.location(data, rel, va)


class CtrFlagSetterRenderExactTest(unittest.TestCase):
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



class PinnedConstants0515Test(unittest.TestCase):
    def test_pinned_constants_refused_0515(self):
        # SETTER rebound bound another function as the
        # ctr-flag setter, FIXED mutated in place pinned
        # another flag-store byte, CALLS/REFERENCES
        # rebound spelled another check/slot target,
        # OK_TAG rewritten kept another result tag, and
        # a rewritten SHA256 was spelled by bind as the
        # target digest. The dicts could be mutated in
        # place and the names rebound or deleted
        # unchecked.
        names = ('SHA256', 'SETTER', 'KEY_ACTION', 'CHECK',
                 'MOVE_TOKEN', 'DROP', 'BLP_SLOT',
                 'REGISTRY_SLOT', 'OK_TAG', 'FIXED', 'CALLS',
                 'REFERENCES', 'STRINGS', 'LOCATIONS')
        saved = {name: getattr(packet, name) for name in names}
        try:
            for field in names:
                setattr(packet, field, 0)
                try:
                    with self.assertRaisesRegex(
                            ValueError, "not the pinned value"):
                        packet.render({'a': 1})
                finally:
                    setattr(packet, field, saved[field])
            packet.FIXED[0x5583120] = 'b000'
            try:
                with self.assertRaisesRegex(
                        ValueError, "not the pinned value"):
                    packet.location(b'', {}, 0)
            finally:
                packet.FIXED[0x5583120] = saved['FIXED'][0x5583120]
            del packet.SETTER
            with self.assertRaisesRegex(
                    ValueError, "not the pinned value"):
                packet.bind(b'', [])
        finally:
            for name, value in saved.items():
                setattr(packet, name, value)
        self.assertEqual(packet.render({'a': 1}),
                         b'{\n  "a": 1\n}\n')


if __name__ == '__main__':
    unittest.main()
