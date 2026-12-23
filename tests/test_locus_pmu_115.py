"""Node #115 Locus field pmu. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
import locus_pmu_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-locus-pmu-115/evidence.json'


class LocusPmuTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        cls.result = packet.bind(cls.data)

    def test_pmu_is_required_u64(self):
        self.assertEqual(self.result['field']['key'], 'pmu')
        self.assertEqual(self.result['value']['reader']['relocated_to'], '0x14b7aa0')
        self.assertEqual(self.result['missing']['default'], 'none')
        self.assertEqual(self.result['value']['markers']['0xcf']['meaning'], 'u64')
        self.assertFalse(self.result['gates_changed'])

    def test_committed_packet_matches(self):
        self.assertEqual(packet.render(self.result), PACKET.read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(packet.main(['--out', tmp, '--check']), 0)

    def _off(self, data, va):
        sec = next(s for s in sections(data)
                   if s['type'] != 8 and s['address'] <= va < s['address'] + s['size'])
        return sec['offset'] + va - sec['address']

    def _patch(self, data, va, new):
        off = self._off(data, va)
        broken = bytearray(data)
        broken[off:off + len(new)] = new
        return bytes(broken)

    def _bump_rel32(self, data, va, by=1):
        rel = struct.unpack('<i', packet.read_va(data, va, 4))[0]
        return self._patch(data, va, struct.pack('<i', rel + by))

    def _rejects(self, data, why):
        with self.assertRaisesRegex(ValueError, why):
            packet.bind(data)

    def test_seen_flag_rejected(self):
        # cmp [rsp+0xa0],1 -> 2
        self._rejects(self._patch(self.data, 0x332ca44, b'\x02'), 'seen flag compared')

    def test_result_tag_rejected(self):
        # cmp al,9 -> 8
        self._rejects(self._patch(self.data, 0x332d831, b'\x08'), 'result tag compared')

    def test_slot_call_rejected(self):
        self._rejects(self._bump_rel32(self.data, 0x332d81c, 8), 'not through slot')

    def test_duplicate_branch_rejected(self):
        self._rejects(self._bump_rel32(self.data, 0x332ca47), 'branch at 0x332ca45')

    def test_name_text_rejected(self):
        # pmu -> qmu
        self._rejects(self._patch(self.data, packet.NAME, b'q'), "string at 0x794eb4")

    def test_template_text_rejected(self):
        self._rejects(self._patch(self.data, packet.TEMPLATE + 1, b'n'), 'string at 0x4325c4')

    def test_missing_builder_rejected(self):
        self._rejects(self._bump_rel32(self.data, 0x332fbce), 'branch at 0x332fbcd')

    def test_u64_table_entry_rejected(self):
        self._rejects(self._bump_rel32(self.data, packet.TABLE + 4 * (0xcf - 0xc0)), 'marker 0xcf')

    def test_negative_check_rejected(self):
        # js -> jns at the fixint arm
        self._rejects(self._patch(self.data, 0x14b7ba1, b'\x89'), 'fixint >= 0')

    def test_float_tag_rejected(self):
        self._rejects(self._patch(self.data, 0x1516606, b'\x04'), 'unexpected float')

    def test_success_tag_rejected(self):
        self._rejects(self._patch(self.data, 0x14b7d10, b'\x08'), 'success tag 9')

    def test_relocation_rejected(self):
        saved = packet.READER
        packet.READER = saved + 1
        try:
            with self.assertRaisesRegex(ValueError, 'relocated to'):
                packet.slot_call(self.data)
        finally:
            packet.READER = saved

    def test_holder_rejected(self):
        saved = packet.HOLDERS
        packet.HOLDERS = {**saved, packet.SLOT_CALL: packet.READER}
        try:
            with self.assertRaisesRegex(ValueError, 'not in function'):
                packet.bind(self.data)
        finally:
            packet.HOLDERS = saved



class ExactTypeControls(unittest.TestCase):
    def test_exact_operand_types(self):
        import struct
        from unittest import mock
        class ResultDict(dict):
            pass
        raw = bytearray(200)
        raw[0:6] = b'\xff\x15' + struct.pack('<i', 0x200 - 6)
        raw[64:88] = struct.pack('<QQq', 0x300, 8, 0x400)
        data = bytes(raw)
        secs = [{'type': 1, 'address': 0, 'size': len(data), 'offset': 0, 'name': '.text'},
                {'type': 4, 'address': 0x1000, 'size': 24, 'offset': 64, 'name': '.rela.dyn'}]
        with mock.patch.object(packet, 'sections', lambda data: secs):
            self.assertEqual(packet.read_va(data, 0, 2), b'\xff\x15')
            self.assertEqual(packet.rel_target(data, 0, 6), 0x200)
            self.assertEqual(packet.relocation(data, 0x300), 0x400)
            for fn, args in ((packet.read_va, (bytearray(data), 0, 2)),
                             (packet.read_va, (data, True, 2)),
                             (packet.read_va, (data, 0, True)),
                             (packet.rel_target, (bytearray(data), 0, 6)),
                             (packet.relocation, (bytearray(data), 0x300)),
):
                with self.assertRaises(ValueError):
                    fn(*args)
        with self.assertRaises(ValueError):
            packet.bind(bytearray(data))
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))
        # Genuine bind shape renders byte-identically; inexact
        # spellings json.dumps would silently rewrite / emit as
        # invalid JSON must refuse.
        self.assertEqual(
            packet.render({'a': [1, True, None], 'b': {'c': 'x'}}),
            b'{\n  "a": [\n    1,\n    true,\n    null\n  ],\n'
            b'  "b": {\n    "c": "x"\n  }\n}\n')
        class TextStr(str):
            pass
        class ItemList(list):
            pass
        for bad in ({'a': (1, 2)}, {1: 'x'}, {True: 'x'},
                    {'a': 0.4}, {'a': float('nan')},
                    {'a': float('inf')}, {'a': b'x'},
                    {'a': TextStr('x')}, {'a': ItemList([1])},
                    {'a': {'b': (1,)}}, {'a': '\ud800'},
                    {'\ud800': 1}):
            with self.assertRaises(ValueError):
                packet.render(bad)


class LocusPmuRenderCycleTest(unittest.TestCase):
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


if __name__ == '__main__':
    unittest.main()
