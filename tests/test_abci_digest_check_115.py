"""Node #115 abci digest check in the step wrappers. Mutations stay in a copied image."""
import copy
import json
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

    def test_wrapper_b_compare_rejected(self):
        # B movdqu xmm0, [r13+0x58] -> [r13+0x50]
        self._rejects(self._patch(0x5a07531 + 5, b'\x50'))



class ExactRecordTests(unittest.TestCase):
    """Exact-read gates: aliases and raw leaks refuse, genuine records pass."""

    ERR = getattr(packet, 'EvidenceError', ValueError)

    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def _fdes_variant(self, mutate):
        fdes = copy.deepcopy(self.fdes)
        mutate(fdes)
        return fdes

    def _result_variant(self, mutate):
        result = copy.deepcopy(self.result)
        mutate(result)
        return result

    def test_genuine_control(self):
        self.assertEqual(self.result['compare']['sites'], ['0x5a05d07', '0x5a07527'])
        self.assertEqual(self.result['compare']['wrappers'], ['0x5a04e40', '0x5a06600'])
        self.assertEqual(self.result['map_fill']['insert_calls'], ['0x5a07fe5', '0x5a08845'])
        panics = [hex(v) for v in packet.lea_refs(self.data, packet.PANIC_TEMPLATE)]
        self.assertEqual(panics, self.result['panic_template_refs']['sites'])
        self.assertEqual(json.loads(packet.render(self.result)), self.result)
        self.assertEqual(packet.bind(self.data, copy.deepcopy(self.fdes)), self.result)

    def test_data_and_target_aliases_rejected(self):
        with self.assertRaises(self.ERR):
            packet.bind(bytearray(self.data), copy.deepcopy(self.fdes))
        with self.assertRaises(self.ERR):
            packet.lea_refs(memoryview(self.data), packet.PANIC_TEMPLATE)
        with self.assertRaises(self.ERR):
            packet.lea_refs(self.data, float(packet.PANIC_TEMPLATE))
        with self.assertRaises(self.ERR):
            packet.lea_refs(self.data, True)
        with self.assertRaises(self.ERR):
            packet.lea_refs(self.data, str(packet.PANIC_TEMPLATE))
        with self.assertRaises(self.ERR):
            packet.lea_refs(self.data, -1)
        with self.assertRaises(self.ERR):
            packet.lea_refs(self.data, 1 << 64)
        with self.assertRaises(self.ERR):
            packet.bind(self.data, tuple(copy.deepcopy(self.fdes)))

    def test_fdes_record_defects_rejected(self):
        variants = [
            lambda f: f[0].update(extra=1),
            lambda f: f[0].pop('cie'),
            lambda f: f[0].update(start=float(f[0]['start'])),
            lambda f: f[0].update(start=True),
            lambda f: f[0].update(end=f[0]['start'] - 1),
            lambda f: f[0].update(lsda=1.0),
            lambda f: f[0].update(section=3),
        ]
        for mutate in variants:
            with self.assertRaises(self.ERR):
                packet.bind(self.data, self._fdes_variant(mutate))
        with self.assertRaises(self.ERR):
            packet.bind(self.data, list(reversed(copy.deepcopy(self.fdes))))
        with self.assertRaises(self.ERR):
            packet.bind(self.data, [[1, 2]] + copy.deepcopy(self.fdes[1:]))
        with self.assertRaises(self.ERR):
            packet.bind(self.data, {'start': 1})

    def test_render_record_defects_rejected(self):
        with self.assertRaises(self.ERR):
            packet.render([1])
        variants = [
            lambda r: r['map_fill'].update(trim_at_len=True),
            lambda r: r['map_fill'].update(trim_at_len=51.0),
            lambda r: r['compare'].update(sites=tuple(r['compare']['sites'])),
            lambda r: r['compare'].update(sites=[0x5a05d07, 0x5a07527]),
            lambda r: r.update(gates_changed=1),
            lambda r: r.update(extra=1),
            lambda r: r.pop('compare'),
            lambda r: r.update(sha256=r['sha256'].upper()),
            lambda r: r['map_fill']['value_fn'].pop('B'),
            lambda r: r['panic_template_refs'].update(functions=['0x5a04e40']),
            lambda r: r['compare'].update(map=b'x'),
        ]
        for mutate in variants:
            with self.assertRaises(self.ERR):
                packet.render(self._result_variant(mutate))

    def test_generate_main_and_dep_returns_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(self.ERR):
                packet.generate(binary=str(packet.TARGET), output=Path(tmp) / 'a')
            with self.assertRaises(self.ERR):
                packet.generate(binary=packet.TARGET, output=str(Path(tmp) / 'b'))
            with self.assertRaises(self.ERR):
                packet.main(('--out', str(Path(tmp) / 'c')))
            with self.assertRaises(self.ERR):
                packet.main(['--out', 123])
            with self.assertRaises(self.ERR):
                packet.main('--check')
        old_calls = packet.direct_calls
        packet.direct_calls = lambda data, target: [float(0x5a07fe5), float(0x5a08845)]
        try:
            with self.assertRaises(self.ERR):
                packet.bind(self.data, copy.deepcopy(self.fdes))
        finally:
            packet.direct_calls = old_calls
        old_reloc = packet.relative_relocations
        packet.relative_relocations = lambda data: {packet.RECORD_SLOT: float(packet.RECORD)}
        try:
            with self.assertRaises(self.ERR):
                packet.bind(self.data, copy.deepcopy(self.fdes))
        finally:
            packet.relative_relocations = old_reloc


if __name__ == '__main__':
    unittest.main()
