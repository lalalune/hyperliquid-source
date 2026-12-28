"""Node #115 info_server sleep flag and inner sleep future. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import info_user_ip_future_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-info-user-ip-future-115/evidence.json'


class InfoUserIpFutureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_flag_chain(self):
        flag = self.result['flag']
        self.assertEqual(len(flag['flag_byte_stores']), 5)
        self.assertEqual(flag['flag_byte_stores'][0], 'mov word [rbx+0x6da], 0')
        self.assertEqual(flag['rsp10_operands'], 13)
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_sleep_future(self):
        inner = self.result['inner_future']
        self.assertIn('0.014', inner['argument'])
        self.assertEqual(inner['outer']['location'], 'base/src/lu.rs:63:46')
        self.assertEqual(inner['inner']['location'], 'base/src/lu.rs:74:57')
        self.assertIn('base/src/lu.rs:75:5', inner['inner']['timer'])
        self.assertTrue(inner['poll_fn_location'].endswith('tokio/src/time/sleep.rs:467:23'))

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

    def test_exact_type_refusals(self):
        class EvilBytes(bytes):
            def __getitem__(self, key):
                return bytes.fromhex('4084ed')

        class EvilInt(int):
            pass

        # A bytes subclass must not fabricate the flag-test instruction.
        with self.assertRaises(ValueError):
            packet.fixed(EvilBytes(self.data), 0x2e3fd51, '4084ed')
        for bad in (bytearray(self.data), EvilBytes(self.data)):
            with self.assertRaises(ValueError):
                packet.read_va(bad, 0x2e3fd51, 3)
            with self.assertRaises(ValueError):
                packet.relative_relocations(bad)
        for va, size in ((True, 3), (EvilInt(0x2e3fd51), 3), (0x2e3fd51, True),
                         (0x2e3fd51, EvilInt(3))):
            with self.assertRaises(ValueError):
                packet.read_va(self.data, va, size)
        with self.assertRaises(ValueError):
            packet.jump_table(self.data, packet.OUTER_TABLE, True)
        with self.assertRaises(ValueError):
            packet.flag_byte_census(self.data, True, packet.HANDLER)
        with self.assertRaises(ValueError):
            packet.rsp10_census(self.data, packet.HANDLER, EvilInt(packet.HANDLER))
        with self.assertRaises(ValueError):
            packet.lea_refs(self.data, packet.HANDLER, packet.HANDLER, True)
        with self.assertRaises(ValueError):
            packet.extent(self.fdes, EvilInt(packet.HANDLER))
        # Exact spellings still work.
        packet.fixed(self.data, 0x2e3fd51, '4084ed')
        self.assertEqual(packet.read_va(self.data, 0x2e3fd51, 3).hex(), '4084ed')

    def test_exact_qword_range_refusals(self):
        class EvilDict(dict):
            def __getitem__(self, key):
                return packet.LOC_OUTER

        # A negative size used to slice almost the whole image back.
        for va, size in ((packet.HANDLER, -1), (-1, 1), (packet.HANDLER, 1 << 64)):
            with self.assertRaisesRegex(ValueError, 'qword address range'):
                packet.read_va(self.data, va, size)
        with self.assertRaisesRegex(ValueError, 'non-empty exact hex'):
            packet.fixed(self.data, packet.HANDLER, '')
        with self.assertRaisesRegex(ValueError, 'disp32'):
            packet.rip_target(self.data, packet.HANDLER, bytes.fromhex('4084ed'), 3)
        for fn, args in ((packet.lea_refs, (self.data, packet.HANDLER + 16, packet.HANDLER, packet.HANDLER)),
                         (packet.lea_refs, (self.data, packet.HANDLER, packet.HANDLER, -1)),
                         (packet.flag_byte_census, (self.data, packet.HANDLER + 16, packet.HANDLER)),
                         (packet.rsp10_census, (self.data, packet.HANDLER + 16, packet.HANDLER)),
                         (packet.jump_table, (self.data, packet.OUTER_TABLE, 0)),
                         (packet.jump_table, (self.data, packet.OUTER_TABLE, -1))):
            with self.assertRaisesRegex(ValueError, 'qword address range'):
                fn(*args)
        for rel in (EvilDict(), [], {packet.LOC_OUTER: True}):
            with self.assertRaisesRegex(ValueError, 'exact (dict|qword)'):
                packet.location(self.data, rel, packet.LOC_OUTER)
        for fdes, va in ((({'start': 0, 'end': 2},), 1),
                         ([{'start': True, 'end': 2}], 1),
                         ([{'start': 0, 'end': 2}], -1)):
            with self.assertRaisesRegex(ValueError, 'exact'):
                packet.extent(fdes, va)
        with self.assertRaisesRegex(ValueError, 'bind requires exact'):
            packet.bind(bytearray(self.data), self.fdes)
        # Exact spellings still work.
        self.assertEqual(packet.read_va(self.data, 0x2e3fd51, 3).hex(), '4084ed')
        self.assertEqual(len(packet.jump_table(self.data, packet.OUTER_TABLE, 4)), 4)
        self.assertEqual(packet.extent(self.fdes, packet.HANDLER)[0] <= packet.HANDLER, True)

    def test_zero_store_rejected(self):
        # mov word [rbx+0x6da], 0 -> 1
        self._rejects(self._patch(0x2e3f7e2 + 7, b'\x01'))

    def test_xor_ebp_rejected(self):
        # xor ebp, ebp -> xor ebp, eax
        self._rejects(self._patch(0x2e3f805 + 1, b'\xe8'))

    def test_flag_test_rejected(self):
        # je 0x2e3ff0e -> jne
        self._rejects(self._patch(0x2e3fd54 + 1, b'\x85'))

    def test_argument_rejected(self):
        # 0.014 -> another f64
        self._rejects(self._patch(0x2e3fd71, struct.pack('<d', 0.015)))

    def test_zero_shortcut_rejected(self):
        # jne -> je after the 0.0 compare
        self._rejects(self._patch(0x2d4f7c2, b'\x74'))

    def test_timer_location_rejected(self):
        # lu.rs:75:5 -> line 76
        self._rejects(self._patch(packet.LOC_TIMER + 16, b'\x4c'))

    def test_poll_slot_rejected(self):
        # call [rip+slot] retargeted by one qword
        self._rejects(self._patch(0x2d4fad0 + 2, struct.pack('<i', 0x3790d82 + 8)))

    def test_jump_table_into_span_rejected(self):
        # first entry of the 0x616454 table retargeted into the ebp span (0x2e3f810)
        self._rejects(self._patch(0x616454, struct.pack('<i', 0x2e3f810 - 0x616454)))

    def test_jump_table_to_span_end_accepted(self):
        # Span ends are exclusive (module docstring): 0x2e3f91e is
        # the first byte after the ebp span -- the chain itself
        # places `state +0x6b2 <- bpl` there -- so a table entry
        # landing exactly on a span end is not inside the span.
        # The into_spans check used <= e and refused it, unlike
        # the span_writes check above it which uses < e.
        broken = self._patch(0x616454, struct.pack('<i', 0x2e3f91e - 0x616454))
        result = packet.bind(broken, self.fdes)
        self.assertIn('0x2e3f91e', result['flag']['jump_tables']['0x616454'])

    def test_jump_table_non_qword_target_rejected(self):
        # Entries are signed disp32 offsets from the table base: an
        # entry of -2**31 lands below zero, which is not an address
        # the native jump can take. It used to flow into the
        # evidence as a negative hex target instead of refusing,
        # unlike rip_target's qword-target check.
        broken = self._patch(0x616454, struct.pack('<i', -(1 << 31)))
        with self.assertRaisesRegex(ValueError, 'qword addresses'):
            packet.jump_table(broken, 0x616454, 4)
        self._rejects(broken)
        # The genuine table still decodes to in-range targets.
        self.assertTrue(all(0 <= t < 1 << 64 for t in
                            packet.jump_table(self.data, 0x616454, 4)))



    def test_respelled_fde_fields_refuse(self):
        # A str-subclass key hash-equal to 'start'/'end' in an
        # fde record supplied that field to extent() through dict
        # lookup. Exact stored keys behave the same, and a record
        # after the match stays unread.

        class Resp(str):
            pass

        def respell(record, field):
            record = dict(record)
            record[Resp(field)] = record.pop(field)
            return record

        good = [{'start': 0x1000, 'end': 0x1010},
                {'start': 0x9000, 'end': 0xA000}]
        self.assertEqual(packet.extent(good, 0x1008), (0x1000, 0x1010))
        for field in ('start', 'end'):
            with self.assertRaises(ValueError):
                packet.extent([respell(good[0], field), good[1]], 0x1008)
            self.assertEqual(
                packet.extent([good[0], respell(good[1], field)], 0x1008),
                (0x1000, 0x1010))


class InfoUserIpFutureSurrogateRender1815Test(unittest.TestCase):
    def test_render_refuses_surrogate_text_1815(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 instead of refusing.
        self.assertEqual(packet.render({'a': 'x'}),
                         b'{\n  "a": "x"\n}\n')
        for bad in ({'a': '\ud800'}, {'\ud800': 1},
                    {'a': ['\udfff']}, {'a': ('\ud800',)}):
            with self.assertRaises(ValueError):
                packet.render(bad)


class DeletedModuleFieldTests(unittest.TestCase):
    def test_deleted_module_fields_refused(self):
        cases = [('sections', lambda: packet.read_va(b'\x90', 0x1000, 1)), ('read_va', lambda: packet.fixed(b'\x90', 0x1000, '90')), ('json', lambda: packet.render({'a': 1})), ('struct', lambda: packet.relative_relocations(b''))]
        for field, call in cases:
            saved = getattr(packet, field)
            delattr(packet, field)
            try:
                with self.assertRaisesRegex(ValueError, 'missing field'):
                    call()
            finally:
                setattr(packet, field, saved)

if __name__ == '__main__':
    unittest.main()
