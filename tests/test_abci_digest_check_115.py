"""Node #115 abci digest check in the step wrappers. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import abci_digest_check_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-digest-check-115/evidence.json'


class AbciDigestCheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_censuses(self):
        self.assertEqual(self.result['compare']['sites'], ['0x5a05d07', '0x5a07527'])
        self.assertEqual(self.result['compare']['wrappers'], ['0x5a04e40', '0x5a06600'])
        self.assertEqual(self.result['map_fill']['insert_calls'], ['0x5a07fe5', '0x5a08845'])
        self.assertEqual(self.result['panic_template_refs']['functions'], ['0x2d23610', '0x5a04e40', '0x5a06600'])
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

    def test_entry_offset_rejected(self):
        # movdqu xmm2, [r13+0x48] -> [r13+0x40]
        self._rejects(self._patch(0x5a05d07 + 5, b'\x40'))

    def test_entry_stride_rejected(self):
        # add r13, 0x68 -> 0x60
        self._rejects(self._patch(0x5a05d2e + 3, b'\x60'))

    def test_map_offset_rejected(self):
        # lea rbp, [r12+0x400] -> [r12+0x408]
        self._rejects(self._patch(0x5a05cc8 + 4, b'\x08'))

    def test_full_match_mask_rejected(self):
        # cmp eax, 0xffff -> 0xfffe
        self._rejects(self._patch(0x5a05d23 + 1, b'\xfe'))

    def test_trim_length_rejected(self):
        # cmp rdx, 0x33 -> 0x34
        self._rejects(self._patch(0x5a03fc1 + 3, b'\x34'))

    def test_divisor_offset_rejected(self):
        # mov rcx, [rsi+0x39c8] -> [rsi+0x39d0]
        self._rejects(self._patch(0x5a07f85 + 3, b'\xd0'))

    def test_panic_string_rejected(self):
        # computed -> Computed
        self._rejects(self._patch(0x44c994, b'C'))

    def test_third_panic_template_ref_rejected(self):
        # The lea to the panic template outside the wrappers (in 0x2d23610)
        # is part of the census bind() reports: moving its displacement by
        # one must reject, not just change the evidence.
        self._rejects(self._patch(0x2d2511b + 3, bytes([self._byte(0x2d2511b + 3) ^ 1])))

    def _byte(self, va):
        sec = next(s for s in sections(self.data)
                   if s['type'] != 8 and s['address'] <= va < s['address'] + s['size'])
        return self.data[sec['offset'] + va - sec['address']]

    def test_wrapper_b_compare_rejected(self):
        # B movdqu xmm0, [r13+0x58] -> [r13+0x50]
        self._rejects(self._patch(0x5a07531 + 5, b'\x50'))


class ExactTypeControls(unittest.TestCase):
    def test_exact_operand_types(self):
        from unittest import mock
        class ResultDict(dict): pass
        class FdesList(list): pass
        gap = 0x5a07527 - 0x5a05d07
        code = packet.COMPARE + bytes(gap - len(packet.COMPARE)) + packet.COMPARE
        frames = {0x5a05d07: packet.WRAPPER_A, 0x5a07527: packet.WRAPPER_B,
                  0x2d2511b: 0x2d23610, 0x5a061ff: packet.WRAPPER_A,
                  0x5a07a54: packet.WRAPPER_B}
        with mock.patch.object(packet, 'fixed', lambda *a: None), \
             mock.patch.object(packet, 'rip_target',
                               lambda d, va, p, l: next(x[3] for x in packet.REFERENCES if x[0] == va)), \
             mock.patch.object(packet, 'read_va', lambda d, va, n: packet.STRINGS[va]), \
             mock.patch.object(packet, 'relative_relocations',
                               lambda d: {packet.RECORD_SLOT: packet.RECORD}), \
             mock.patch.object(packet, 'text', lambda d: (0x5a05d07, code)), \
             mock.patch.object(packet, 'lea_refs',
                               lambda d, t: [0x2d2511b, 0x5a061ff, 0x5a07a54]), \
             mock.patch.object(packet, 'frame', lambda f, v: frames[v]), \
             mock.patch.object(packet, 'direct_calls',
                               lambda d, fn: [0x5a07fe5, 0x5a08845]):
            self.assertEqual(packet.bind(bytes(64), [])['sha256'], packet.SHA256)
            for args in ((bytearray(64), []), (bytes(64), FdesList())):
                with self.assertRaises(ValueError):
                    packet.bind(*args)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))


import struct
from unittest import mock


class TruncatedInputRegressionTests(unittest.TestCase):
    def _bind(self, fdes):
        gap = 0x5A07527 - 0x5A05D07
        code = packet.COMPARE + bytes(gap - len(packet.COMPARE)) + packet.COMPARE
        with mock.patch.object(packet, 'fixed', lambda *a: None), \
                mock.patch.object(packet, 'rip_target', lambda d, va, p, l: next(x[3] for x in packet.REFERENCES if x[0] == va)), \
                mock.patch.object(packet, 'read_va', lambda d, va, n: packet.STRINGS[va]), \
                mock.patch.object(packet, 'relative_relocations', lambda d: {packet.RECORD_SLOT: packet.RECORD}), \
                mock.patch.object(packet, 'text', lambda d: (0x5A05D07, code)), \
                mock.patch.object(packet, 'lea_refs', lambda d, t: [0x2D2511B, 0x5A061FF, 0x5A07A54]), \
                mock.patch.object(packet, 'direct_calls', lambda d, fn: [0x5A07FE5, 0x5A08845]):
            return packet.bind(bytes(64), fdes)

    def _fdes(self):
        return [{'start': 0x2D23610, 'end': 0x2D30000},
                {'start': packet.WRAPPER_A, 'end': packet.WRAPPER_A + 0x2000},
                {'start': packet.WRAPPER_B, 'end': packet.WRAPPER_B + 0x2000}]

    def test_bind_validates_reached_fde_records(self):
        good = self._fdes()
        self.assertEqual(self._bind(good)['compare']['wrappers'], ['0x5a04e40', '0x5a06600'])
        self.assertEqual(self._bind(good + [{'start': 0x9000000}])['compare']['wrappers'], ['0x5a04e40', '0x5a06600'])
        for bad in ([{'end': 1}] + good,
                    [{'start': packet.WRAPPER_A}] + [f for f in good if f['start'] != packet.WRAPPER_A],
                    [{'start': float(packet.WRAPPER_A), 'end': packet.WRAPPER_A + 0x2000}] + [f for f in good if f['start'] != packet.WRAPPER_A]):
            with self.assertRaises(ValueError):
                self._bind(bad)

    def test_respelled_fde_fields_refuse(self):
        # A str-subclass key hash-equal to 'start'/'end' in an
        # fde record supplied that field to bind() through dict
        # lookup. Exact stored keys behave the same.
        class Resp(str):
            pass

        def respell(record, field):
            record = dict(record)
            record[Resp(field)] = record.pop(field)
            return record

        good = self._fdes()
        self.assertEqual(self._bind(good)['compare']['wrappers'], ['0x5a04e40', '0x5a06600'])
        with self.assertRaises(ValueError):
            self._bind([respell(good[0], 'start')] + good[1:])
        with self.assertRaises(ValueError):
            self._bind([good[0], respell(good[1], 'end')] + good[2:])

    def test_lea_refs_refuses_aliased_target(self):
        lea_code = b'\x48\x8d\x3d' + struct.pack('<i', packet.PANIC_TEMPLATE - 0x5A061FF - 7)
        with mock.patch.object(packet, 'text', lambda d: (0x5A061FF, lea_code)):
            self.assertEqual(packet.lea_refs(b'xx', packet.PANIC_TEMPLATE), [0x5A061FF])
            with self.assertRaises(ValueError):
                packet.lea_refs(b'xx', float(packet.PANIC_TEMPLATE))
        with self.assertRaises(ValueError):
            packet.lea_refs(b'xx', True)
        with self.assertRaises(ValueError):
            packet.lea_refs(bytearray(b'xx'), packet.PANIC_TEMPLATE)

    def test_render_rejects_fabricated_values(self):
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        for bad in ({'a': b'x'}, {1: 'a'}, {'a': 1.5}, {'a': [{'b': b'x'}]}):
            with self.assertRaises(ValueError):
                packet.render(bad)


class RenderCycleTest(unittest.TestCase):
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


class AbciDigestCheckSurrogateRenderTest(unittest.TestCase):
    def test_render_refuses_surrogate_text(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 instead of refusing.
        self.assertEqual(packet.render({'a': 'x'}),
                         b'{\n  "a": "x"\n}\n')
        for bad in ({'a': '\ud800'}, {'\ud800': 1}, {'a': ['\udfff']}):
            with self.assertRaises(ValueError):
                packet.render(bad)

if __name__ == '__main__':
    unittest.main()
