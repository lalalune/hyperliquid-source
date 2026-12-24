"""Node #115 step-wrapper quorum entry origin. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import digest_quorum_entries_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-digest-quorum-entries-115/evidence.json'


class DigestQuorumEntriesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_censuses(self):
        calls = self.result['calls']
        self.assertEqual(calls['produce_a'], ['0x5a055b0'])
        self.assertEqual(calls['produce_b'], ['0x5a06db6'])
        self.assertEqual(calls['take'], ['0x5488dd2', '0x548bf13'])
        self.assertEqual(calls['insert'], ['0x54ca888', '0x54cb058'])
        self.assertEqual(self.result['entry']['size'], '0x68')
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

    def test_slice_pointer_slot_rejected(self):
        # mov rsi, [rsp+0x180] -> [rsp+0x188]
        self._rejects(self._patch(0x5a05671 + 4, b'\x88'))

    def test_entry_stride_rejected(self):
        # imul rdi, rbx, 0x68 -> 0x60
        self._rejects(self._patch(0x5a05686 + 3, b'\x60'))

    def test_store_offset_rejected(self):
        # lea rsi, [r12+0x3d98] -> +0x3d90
        self._rejects(self._patch(0x548beed + 4, b'\x90'))

    def test_result_pointer_field_rejected(self):
        # mov [rax+0x20], rdx -> [rax+0x18]
        self._rejects(self._patch(0x548c22d + 3, b'\x18'))

    def test_threshold_rejected(self):
        # sub rax, 1000 -> 1001
        self._rejects(self._patch(0x5afa20e + 2, b'\xe9'))

    def test_filter_field_rejected(self):
        # cmp qword [rbp-0x68], 0 -> [rbp-0x60]
        self._rejects(self._patch(0x5afa2b0 + 3, b'\xa0'))

    def test_producer_store_rejected(self):
        # lea rdi, [rbp+0x3d98] -> +0x3da0
        self._rejects(self._patch(0x54cb042 + 3, b'\xa0'))

    def test_take_call_retarget_rejected(self):
        # call 0x5afa1f0 at 0x548bf13 retargeted by one byte
        self._rejects(self._patch(0x548bf13 + 1, b'\xd9'))

    def test_tuple_fdes_bind_like_the_list(self):
        # bind validates fdes as a list or tuple of records, but
        # frame() requires an exact list, so a tuple was refused
        # downstream instead of binding like the same list.
        self.assertEqual(packet.bind(self.data, tuple(self.fdes)),
                         self.result)

    def test_pinned_table_inputs_and_entry_drop_census_are_exact(self):
        with self.assertRaises(TypeError):
            packet.FIXED[0x5a055a0] = '00'
        with self.assertRaises(ValueError):
            packet.bind(bytearray(self.data), self.fdes)
        with self.assertRaises(ValueError):
            packet.bind(self.data, [{'start': 0}])
        # Clearing the entry-drop census's first caller (0x5444c62):
        # its rel32 operand holds no 0xe8 byte, so the patch removes
        # exactly that one census hit.
        self._rejects(self._patch(0x5444c62 + 1, b'\x00\x00\x00\x00'))


class PinnedConstants0715Test(unittest.TestCase):
    def test_pinned_constants_refused_0715(self):
        # FIXED rebound to an empty table skipped every
        # fixed-byte check, so a patched threshold/slice
        # byte bound clean; FILL_HELPER/FIELD_DROP/
        # MAP_INSERT rebound spelled other routines in
        # the returned evidence while every check still
        # passed; the census/owner constants rebound
        # censused or framed another routine. The names
        # could be rebound or deleted unchecked (the
        # FIXED table itself is read-only, its name was
        # not).
        from types import MappingProxyType
        names = ('WRAPPER_A', 'WRAPPER_B', 'PRODUCE_A', 'PRODUCE_B',
                 'TAKE', 'TAKE2', 'FILL_HELPER', 'ENTRY_DROP',
                 'FIELD_DROP', 'INSERT_DISPATCH', 'INSERT',
                 'MAP_INSERT', 'DISPATCHER_A', 'FIXED')
        saved = {name: getattr(packet, name) for name in names}
        try:
            for field in names:
                setattr(packet, field, object())
                try:
                    with self.assertRaisesRegex(
                            ValueError, 'not the pinned value'):
                        packet.bind(b'', [])
                finally:
                    setattr(packet, field, saved[field])
            packet.FIXED = MappingProxyType({})
            try:
                with self.assertRaisesRegex(
                        ValueError, 'not the pinned value'):
                    packet.bind(b'', [])
            finally:
                packet.FIXED = saved['FIXED']
            del packet.TAKE
            try:
                with self.assertRaisesRegex(
                        ValueError, 'not the pinned value'):
                    packet.bind(b'', [])
            finally:
                packet.TAKE = saved['TAKE']
        finally:
            for name, value in saved.items():
                setattr(packet, name, value)
        self.assertEqual(packet.TAKE, 0x5afa1f0)
        self.assertEqual(packet.FIXED[0x5a055a0],
                         '488dbc2460010000')
        self.assertEqual(packet.WRAPPER_A, 0x5a04e40)


if __name__ == '__main__':
    unittest.main()
