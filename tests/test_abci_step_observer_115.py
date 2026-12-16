"""Node #115 shared value observer (first stage) and its wall-clock tuple provider. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
import abci_step_observer_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-step-observer-115/evidence.json'


class AbciStepObserver115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_observer_shape(self):
        obs = self.result['observer']
        self.assertEqual(obs['fde'], {'start_va': '0x1547530', 'end_va': '0x1548ba3'})
        self.assertEqual(obs['count_multiplier']['factor'], 50)
        self.assertEqual(obs['saturation_constant']['value'], 2.0 ** 64)
        self.assertEqual(obs['tuple_call']['target_va'], '0x1629690')
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_provider_and_census(self):
        prov = self.result['provider']
        self.assertEqual(prov['clock']['edi'], 0)
        self.assertEqual(prov['date_call']['target_va'], '0x1628f50')
        census = self.result['census']
        self.assertEqual(census['observer_slot_calls'], 68)
        self.assertEqual(census['observer_direct_calls'], 0)
        self.assertEqual(census['observer_relative_relocations'], ['0x64e1010'])
        self.assertIn('0x5b2a24c', census['slot_call_sites'])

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

    def test_multiplier_immediate_rejected(self):
        # mov ecx, 50 -> mov ecx, 49
        self._rejects(self._patch(0x15475ba + 1, b'\x31'))

    def test_rollover_compare_offset_rejected(self):
        # cmp [rbx+0x240], edi -> cmp [rbx+0x248], edi
        self._rejects(self._patch(0x1547562 + 2, b'\x48'))

    def test_daily_sum_store_rejected(self):
        # movsd [rbx+0x210], xmm1 -> movsd [rbx+0x218], xmm1
        self._rejects(self._patch(0x1547758 + 4, b'\x18'))

    def test_deque_push_front_rejected(self):
        # dec rsi -> inc rsi (push_back-like head move)
        self._rejects(self._patch(0x15477ad + 2, b'\xc6'))

    def test_running_max_rejected(self):
        # maxsd -> minsd
        self._rejects(self._patch(0x15478dc + 2, b'\x5d'))

    def test_provider_clock_id_rejected(self):
        # xor edi, edi -> xor esi, esi
        self._rejects(self._patch(0x162969d + 1, b'\xf6'))

    def test_provider_epoch_days_rejected(self):
        self._rejects(self._patch(0x162972a + 2, struct.pack('<I', 719162)))

    def test_extra_observer_slot_call_rejected(self):
        pad = packet.OBSERVER_END
        _, run = packet.read_va(self.data, pad, 6)
        if run != b'\xcc' * 6:
            self.skipTest('no int3 padding after the observer FDE')
        disp = packet.OBSERVER_SLOT - (pad + 6)
        self._rejects(self._patch(pad, b'\xff\x15' + struct.pack('<i', disp)))



class ExactRecordTests(unittest.TestCase):
    """Evidence records are gated exactly; respelled or truncated records are refused."""

    SECTIONS = [
        {'name': '.text', 'type': 1, 'address': 0x1000, 'offset': 0, 'size': 0x100},
        {'name': '.rela.dyn', 'type': 4, 'address': 0x2000, 'offset': 0x100, 'size': 48},
    ]

    def _data(self):
        data = bytearray(b'\x90' * 0x128)
        data[0:6] = b'\xff\x15' + struct.pack('<i', 0x2000 - 0x1006)
        data[0x10:0x13] = bytes.fromhex('4885f6')
        data[0x100:0x118] = struct.pack('<QQq', 0x2000, 8, 0x1000)
        data[0x118:0x130] = struct.pack('<QQq', 0x2008, 8, 0x1010)
        return bytes(data)

    def _sections(self, rows=None):
        rows = self.SECTIONS if rows is None else rows
        return unittest.mock.patch.object(
            packet, 'sections', lambda data: [dict(r) if type(r) is dict else r for r in rows])

    def test_read_va_exact(self):
        data = self._data()
        with self._sections():
            self.assertEqual(packet.read_va(data, 0x1000, 6)[1], data[:6])
            for va, size in ((float(0x1000), 6), (0x1000, 6.0), (0x1000, True),
                             (0x1000, -1), (0x1000, 0), ('x', 6)):
                with self.subTest(va=va, size=size), self.assertRaises(ValueError):
                    packet.read_va(data, va, size)
            with self.assertRaises(ValueError):
                packet.read_va(list(data), 0x1000, 6)
            with self.assertRaises(ValueError):
                packet.read_va(data[:0x40], 0x1000, 0x100)

    def test_section_records_exact(self):
        data = self._data()
        variants = []
        for field, value in (('type', 1.0), ('type', True), ('address', float(0x1000)),
                             ('offset', float(0)), ('size', float(0x100))):
            rows = [dict(r) for r in self.SECTIONS]
            rows[0][field] = value
            variants.append(rows)
        rows = [dict(r) for r in self.SECTIONS]
        del rows[0]['size']
        variants.append(rows)
        variants.append([[1, 2], dict(self.SECTIONS[1])])
        for rows in variants:
            with self.subTest(rows=rows), self._sections(rows), self.assertRaises(ValueError):
                packet.read_va(data, 0x1000, 6)
        with unittest.mock.patch.object(packet, 'sections', lambda d: {'a': 1}), \
                self.assertRaises(ValueError):
            packet.read_va(data, 0x1000, 6)

    def test_rip_target_exact(self):
        data = self._data()
        with self._sections():
            self.assertEqual(packet.rip_target(data, 0x1000, b'\xff\x15', 6), 0x2000)
            for prefix, length in ((bytearray(b'\xff\x15'), 6), (memoryview(b'\xff\x15'), 6),
                                   (b'', 6), (b'\xff\x15', 4), (b'\xff\x15', 6.0)):
                with self.subTest(prefix=prefix, length=length), self.assertRaises(ValueError):
                    packet.rip_target(data, 0x1000, prefix, length)

    def test_fixed_exact(self):
        data = self._data()
        with self._sections():
            packet.fixed(data, 0x1010, '4885f6')
            for expect in ('4885F6', '4885f6 ', b'4885f6', bytearray(b'4885f6'), ''):
                with self.subTest(expect=expect), self.assertRaises(ValueError):
                    packet.fixed(data, 0x1010, expect)

    def test_relocations_exact(self):
        data = self._data()
        with self._sections():
            self.assertEqual(packet.relocations(data), [(0x2000, 8, 0x1000), (0x2008, 8, 0x1010)])
            with self.assertRaises(ValueError):
                packet.relocations(data[:0x118])
            with self.assertRaises(ValueError):
                packet.relocations(list(data))
        for field, value in (('type', 4.0), ('size', -24), ('offset', -24), ('offset', float(0x100))):
            rows = [dict(r) for r in self.SECTIONS]
            rows[1][field] = value
            with self.subTest(field=field, value=value), self._sections(rows), \
                    self.assertRaises(ValueError):
                packet.relocations(data)

    def test_frame_exact(self):
        fdes = [{'start': 0x1000, 'end': 0x1100}, {'start': 0x2000, 'end': 0x2100}]
        self.assertEqual(packet.frame(fdes, 0x1000), (0x1000, 0x1100))
        variants = [
            [{'start': float(0x1000), 'end': 0x1100}],
            [{'start': 0x1000, 'end': float(0x1100)}],
            [{'start': True, 'end': 0x1100}],
            [{'start': 0x1000}],
            [[0x1000, 0x1100]],
            fdes + [{'start': 0x3000, 'end': 0x3000}],
            fdes + [{'start': 0x3100, 'end': 0x3000}],
            fdes + [{'start': 0x2000, 'end': 0x2100}],
        ]
        for rows in variants:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                packet.frame(rows, 0x1000)
        for rows in ({'a': 1}, 'x'):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                packet.frame(rows, 0x1000)
        with self.assertRaises(ValueError):
            packet.frame(fdes, float(0x1000))

    def test_text_census_exact(self):
        data = self._data()
        with self._sections():
            direct, through = packet.text_census(data, 0x1000, 0x2000)
            self.assertEqual((direct, through), ([], [(0x1000, 'ff15')]))
            for target, slot in ((float(0x1000), 0x2000), (0x1000, float(0x2000)),
                                 (True, 0x2000), (-1, 0x2000), (0x1000, -1)):
                with self.subTest(target=target, slot=slot), self.assertRaises(ValueError):
                    packet.text_census(data, target, slot)
            with self.assertRaises(ValueError):
                packet.text_census(data[:0x40], 0x1000, 0x2000)
        rows = [dict(r) for r in self.SECTIONS]
        rows[0]['name'] = '.txt'
        with self._sections(rows), self.assertRaises(ValueError):
            packet.text_census(data, 0x1000, 0x2000)
        rows = [dict(r) for r in self.SECTIONS] + [dict(self.SECTIONS[0])]
        with self._sections(rows), self.assertRaises(ValueError):
            packet.text_census(data, 0x1000, 0x2000)

    def test_render_exact(self):
        self.assertEqual(packet.render({'a': [1, 2.5, True, None, 'x']}),
                         b'{\n  "a": [\n    1,\n    2.5,\n    true,\n    null,\n    "x"\n  ]\n}\n')
        circular = {}
        circular['self'] = circular
        for record in ({'v': float('nan')}, {'v': float('inf')}, {1: 'x'}, {1.5: 'x'},
                       {'v': (1, 2)}, {'v': [(1, 2)]}, {'v': {1, 2}}, {'v': b'x'},
                       [1, 2], 'x', circular):
            with self.subTest(record=repr(record)), self.assertRaises(ValueError):
                packet.render(record)

    def test_generate_inputs_exact(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / 'hl-node'
            binary.write_bytes(self._data())
            with self.assertRaises(ValueError):
                packet.generate(binary=str(binary), output=Path(tmp) / 'out')
            with self.assertRaises(ValueError):
                packet.generate(binary=binary, output=str(Path(tmp) / 'out'))
            with unittest.mock.patch.object(packet, 'manifest_item', lambda root, rel: {}), \
                    unittest.mock.patch.object(packet, 'check', lambda *a: None), \
                    self.assertRaises(ValueError):
                packet.generate(binary=binary, output=Path(tmp) / 'out')
            with unittest.mock.patch.object(packet, 'manifest_item', lambda root, rel: [packet.SHA256]), \
                    unittest.mock.patch.object(packet, 'check', lambda *a: None), \
                    self.assertRaises(ValueError):
                packet.generate(binary=binary, output=Path(tmp) / 'out')

if __name__ == '__main__':
    unittest.main()
