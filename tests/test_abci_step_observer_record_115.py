"""Node #115 observer window-record sink 0x1546570. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
import abci_step_observer_record_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-step-observer-record-115/evidence.json'


class AbciStepObserverRecordTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_sink_shape(self):
        sink = self.result['sink']
        self.assertEqual(sink['fde'], ['0x1546570', '0x15466f3'])
        self.assertEqual(sink['direct_calls'], 0)
        self.assertEqual(sink['slot_calls'], 104)
        self.assertEqual(sink['paths_inferred']['hourly'], '{dir}/hourly/{date:%Y%m%d}/{hour}')
        self.assertEqual(self.result['hour_helper']['slot_calls'], 28)
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_observer_use(self):
        use = self.result['observer_use']
        self.assertEqual(use['rotation']['open_panic_location'], 'base/src/liner.rs:28:38')
        self.assertEqual(use['rotation']['cache'], {'+0x130': 'date', '+0x140': 'hourly', '+0x141': 'hour'})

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

    def test_hourly_offset_rejected(self):
        # cmp byte [rsi+0xa8], 1 -> [rsi+0xa9]
        self._rejects(self._patch(0x1546582 + 2, b'\xa9'))

    def test_cached_date_offset_rejected(self):
        # cmp ebp, [r14+0x98] -> [r14+0x9c]
        self._rejects(self._patch(0x15465a5 + 3, b'\x9c'))

    def test_none_niche_rejected(self):
        # movabs rax, 0x8000000000000000 -> 0x8000000000000001
        self._rejects(self._patch(0x154664c + 2, b'\x01'))

    def test_template_rejected(self):
        # /hourly/ -> /hourlz/
        self._rejects(self._patch(packet.HOURLY_TEMPLATE + 8, b'z'))

    def test_date_pattern_rejected(self):
        # %Y%m%d -> %Y%m%e
        self._rejects(self._patch(packet.DATE_PATTERN + 5, b'e'))

    def test_hour_divisor_rejected(self):
        # 0x91a2b3c5 -> 0x91a2b3c6 breaks seconds / 3600 somewhere below 90000
        self._rejects(self._patch(0x1567ae2 + 1, b'\xc6'))

    def test_hour_limit_rejected(self):
        # cmp ecx, 90000 -> 90001
        self._rejects(self._patch(0x1567af3 + 2, struct.pack('<I', 90001)))

    def test_cache_store_rejected(self):
        # mov [rbx+0x141], r13b -> [rbx+0x142]
        self._rejects(self._patch(0x1548982 + 3, b'\x42'))

    def test_writer_offset_rejected(self):
        # cmp [rbx+0xe0], r15 -> [rbx+0xe8]
        self._rejects(self._patch(0x15488ae + 3, b'\xe8'))

    def test_location_line_rejected(self):
        # base/src/liner.rs:28 -> :29
        self._rejects(self._patch(packet.OPEN_LOCATION + 16, struct.pack('<I', 29)))

    def test_sink_slot_census_rejected(self):
        # turn the observer's FF15 sink call into an E8 direct call to the sink
        disp = packet.SINK[0] - (0x15488a3 + 5)
        self._rejects(self._patch(0x15488a3, b'\xe8' + struct.pack('<i', disp) + b'\x90'))



class ExactTypeControls(unittest.TestCase):
    def test_read_rip_fixed_reloc_frame_census_render_exact(self):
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

        with mock.patch.object(packet, 'sections', lambda data: secs):
            self.assertEqual(packet.read_va(data, 5, 2), (5, b'\x90\x90'))
            self.assertEqual(packet.rip_target(data, 0, b'\xe8', 5), 0x100)

            self.assertIsNone(packet.fixed(data, 5, '9090'))
            self.assertEqual(packet.relative_relocations(data), {})
            self.assertEqual(packet.frame([{'start': 0, 'end': 16}], 5), (0, 16))
            self.assertEqual(packet.slot_census(data, 0x100, 0x200), ([0], [7]))
            for fn, args in (
                             (packet.read_va, (bytearray(data), 5, 2)),
                             (packet.read_va, (data, 5.0, 2)),
                             (packet.read_va, (data, 5, True)),
                             (packet.rip_target, (data, 0, bytearray(b'\xe8'), 5)),
                             (packet.rip_target, (data, 0, b'\xe8', 5.0)),

                             (packet.fixed, (data, 5.0, '9090')),
                             (packet.fixed, (data, 5, HexStr('9090'))),
                             (packet.relative_relocations, (bytearray(data),)),
                             (packet.frame, ([{'start': 0, 'end': 16}], 5.0)),
                             (packet.slot_census, (bytearray(data), 0x100, 0x200)),
                             (packet.slot_census, (data, float(0x100), 0x200)),
                             (packet.slot_census, (data, 0x100, float(0x200)))):
                with self.assertRaises(ValueError):
                    fn(*args)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))


import struct
from unittest import mock


class TruncatedInputRegressionTests(unittest.TestCase):

    SECTIONS = [
        {'name': '.text', 'type': 1, 'address': 0x100000, 'offset': 0, 'size': 0x8000},
        {'name': '.rodata', 'type': 1, 'address': 0x200000, 'offset': 0x8000, 'size': 0x4000},
        {'name': '.rela.dyn', 'type': 4, 'address': 0x300000, 'offset': 0xC000, 'size': 96},
        {'name': '.dynsym', 'type': 11, 'address': 0x310000, 'offset': 0xC100, 'size': 96},
        {'name': '.dynstr', 'type': 3, 'address': 0x320000, 'offset': 0xC200, 'size': 0x100},
    ]

    def _data(self):
        data = bytearray(0x10000)
        data[0x10:0x16] = b'\xff\x15' + struct.pack('<i', 10)
        return bytes(data)

    def _patch_sections(self, secs):
        return mock.patch.object(packet, 'sections', lambda data: secs)

    def test_frame_validates_reached_records(self):
        self.assertEqual(packet.frame([{'start': 0x1000, 'end': 0x2000}], 0x1500), (0x1000, 0x2000))
        with self.assertRaises(ValueError):
            packet.frame([{'end': 0x2000}], 0x1500)

    def test_respelled_fde_fields_refuse(self):
        # A str-subclass key hash-equal to 'start'/'end' in an
        # fde record supplied that field to frame() through dict
        # lookup. Exact stored keys behave the same.
        class Resp(str):
            pass

        def respell(record, field):
            record = dict(record)
            record[Resp(field)] = record.pop(field)
            return record

        good = [{'start': 0x1000, 'end': 0x2000}]
        self.assertEqual(packet.frame(good, 0x1500), (0x1000, 0x2000))
        self.assertEqual(packet.frame(good + [{'start': 0x9000, Resp('end'): 0xA000}], 0x1500),
                         (0x1000, 0x2000))
        with self.assertRaises(ValueError):
            packet.frame([respell(good[0], 'start')], 0x1500)
        with self.assertRaises(ValueError):
            packet.frame([respell(good[0], 'end')], 0x1500)

    def test_slot_census_refuses_missing_or_truncated_text(self):
        with self._patch_sections([{'name': '.rodata', 'type': 1, 'address': 0x200000, 'offset': 0, 'size': 0x100}]):
            with self.assertRaises(ValueError):
                packet.slot_census(self._data(), 0x1000, 0x2000)
        with self._patch_sections(self.SECTIONS):
            with self.assertRaises(ValueError):
                packet.slot_census(b'\x00' * 0x100, 0x1000, 0x2000)

    def test_read_helpers_refuse_short_input(self):
        data = self._data()
        with self._patch_sections(self.SECTIONS):
            with self.assertRaises(ValueError):
                packet.rip_target(data, 0x100010, b'\xff\x15', 5)
            with self.assertRaises(ValueError):
                packet.fixed(data, 0x100010, '')
            with self.assertRaises(ValueError):
                packet.read_va(data, 0x100010, -1)
        rela = [{'name': '.rela.dyn', 'type': 4, 'address': 0x300000, 'offset': 0, 'size': 48}]
        with self._patch_sections(rela):
            with self.assertRaises(ValueError):
                packet.relative_relocations(b'\x00' * 24)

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


class AbciStepObserverRecordSurrogateRenderTest(unittest.TestCase):
    def test_render_refuses_surrogate_text(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 instead of refusing.
        self.assertEqual(packet.render({'a': 'x'}), b'{\n  "a": "x"\n}\n')
        for bad in ({'a': '\ud800'}, {'\ud800': 1}, {'a': ['\udfff']}):
            with self.assertRaises(ValueError):
                packet.render(bad)

class OpenLocationRelocationTest(unittest.TestCase):
    # bind() checks eight relocated slots through rel.get(), then
    # dereferenced rel[OPEN_LOCATION] raw for the panic Location
    # name: a binary whose Location pointer carries no relative
    # relocation crashed with KeyError instead of the ValueError
    # every other changed check raises. The synthetic image below
    # satisfies every earlier bind() check; only the Location
    # relocation is present (control) or absent (defect).
    NAME_VA = 0x440000

    def _image(self, with_location_reloc):
        # (name, type, address, size) sections laid out in one buffer
        layout = [('.rodata', 1, 0x430000, 0x50000),
                  ('.text', 1, 0x1400000, 0x200000),
                  ('.data.rel.ro', 1, 0x63F0000, 0x10000),
                  ('.rela.dyn', 4, 0x6500000, 24 * 9)]
        secs, offset = [], 0
        for name, typ, addr, size in layout:
            secs.append({'name': name, 'type': typ, 'address': addr,
                         'offset': offset, 'size': size})
            offset += size
        data = bytearray(offset)

        def put(va, raw):
            for sec in secs:
                if sec['address'] <= va and va + len(raw) <= sec['address'] + sec['size']:
                    at = sec['offset'] + va - sec['address']
                    data[at:at + len(raw)] = raw
                    return
            raise AssertionError(hex(va))

        for table in (packet.SINK_FIXED, packet.FORMATTER_FIXED,
                      packet.HOUR_FIXED, packet.OBSERVER_FIXED):
            for va, expect in table.items():
                put(va, bytes.fromhex(expect))
        refs = (packet.SINK_REFERENCES + packet.FORMATTER_REFERENCES
                + packet.OBSERVER_REFERENCES
                + ((packet.OPEN_LOCATION_LEA, b'\x4c\x8d\x05', 7,
                    packet.OPEN_LOCATION),))
        for va, prefix, length, expect in refs:
            put(va, prefix + struct.pack('<i', expect - (va + length)))
        for va, raw in packet.TEMPLATES.items():
            put(va, raw)
        put(packet.DATE_PATTERN, b'%Y%m%d')
        put(packet.DIGITS, b'00010203')
        put(self.NAME_VA, b'base/src/liner.rs')
        put(packet.OPEN_LOCATION + 8, struct.pack('<QII', 17, 28, 38))
        relocs = [(packet.SINK_SLOT, packet.SINK[0]),
                  (packet.HOUR_SLOT, packet.HOUR[0]),
                  (packet.FORMAT_SLOT, packet.FORMAT),
                  (packet.DATE_FMT_SLOT, packet.DATE_FMT),
                  (packet.U8_FMT_SLOT, packet.U8_FMT),
                  (packet.OPEN_SLOT, packet.OPEN[0]),
                  (packet.FLUSH_SLOT, packet.FLUSH),
                  (packet.GLOBAL_SLOT, packet.GLOBAL)]
        if with_location_reloc:
            relocs.append((packet.OPEN_LOCATION, self.NAME_VA))
        rela = secs[-1]
        for i, (va, addend) in enumerate(relocs):
            at = rela['offset'] + 24 * i
            data[at:at + 24] = struct.pack('<QQq', va, 8, addend)
        fdes = [{'start': lo, 'end': hi} for lo, hi in
                (packet.SINK, packet.HOUR, packet.OPEN, packet.OBSERVER)]
        return bytes(data), secs, fdes

    def test_missing_location_relocation_refuses_cleanly(self):
        data, secs, fdes = self._image(with_location_reloc=True)
        with mock.patch.object(packet, 'sections', lambda data: secs):
            result = packet.bind(data, fdes)
        self.assertEqual(result['observer_use']['rotation']
                         ['open_panic_location'], 'base/src/liner.rs:28:38')
        data, secs, fdes = self._image(with_location_reloc=False)
        with mock.patch.object(packet, 'sections', lambda data: secs):
            with self.assertRaises(ValueError):
                packet.bind(data, fdes)

if __name__ == '__main__':
    unittest.main()
