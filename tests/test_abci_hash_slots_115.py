"""Node #115 abci hash input slots. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
import abci_hash_slots_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-hash-slots-115/evidence.json'


class AbciHashSlotsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        cls.result = packet.bind(cls.data)

    def test_table(self):
        slots = self.result['slots']
        self.assertEqual(len(slots), 59)
        self.assertEqual(slots[0]['box_field'], 'group: base + 15 fields')
        self.assertEqual(slots[0]['type_size'], 128)
        self.assertEqual([s['box_field'] for s in slots[23:24]], ['0x42ac'])
        self.assertEqual(slots[23]['type_size'], 1)
        self.assertEqual(slots[13]['box_field'], '0x10e8')
        self.assertEqual(self.result['entry_table']['distinct_vtables'], 45)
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
            packet.bind(data)

    def test_group_field_rejected(self):
        # lea rax, [r15+0x7c0] -> [r15+0x7c8]
        self._rejects(self._patch(0x4e34d06 + 3, b'\xc8'))

    def test_slot_field_rejected(self):
        # lea rax, [r15+0x3ac0] (slot 1) -> [r15+0x3ac8]
        self._rejects(self._patch(0x4e34def + 3, b'\xc8'))

    def test_builder_form_rejected(self):
        # an instruction outside the three allowed forms in the pointer table
        self._rejects(self._patch(0x4e34d06, b'\x90'))

    def test_entry_pointer_rejected(self):
        # mov rax, [rdi+0x80] (entry 1) -> [rdi+0x88]
        self._rejects(self._patch(0x54423d8 + 3, b'\x88'))

    def test_entry_vtable_rejected(self):
        # lea rax, [rip+...] for entry 0's vtable moves by 8
        self._rejects(self._patch(0x54423cc + 3, b'\x95'))

    def test_slot_count_rejected(self):
        # cmp qword [rsi+0x10], 59 -> 60
        self._rejects(self._patch(0x5442a2d + 4, b'\x3c'))

    def test_leaf_tag_rejected(self):
        # dec rcx -> inc rcx (leaf test no longer 0x8000000000000000)
        self._rejects(self._patch(0x141a275 + 2, b'\xc1'))

    def test_skip_constant_rejected(self):
        # movabs rcx, 0x8000000000000001 -> 0x8000000000000002 at the child skip
        self._rejects(self._patch(0x141a3c5 + 2, b'\x02'))



class ExactTypeControls(unittest.TestCase):
    def test_builder_entry_and_bind_require_exact_bytes(self):
        import struct
        from unittest import mock
        builder = b''.join(b'\x49\x8d\x87' + struct.pack('<i', k * 8)
                           + b'\x48\x89\x84\x24' + struct.pack('<i', packet.POINTER_BASE + k * 8)
                           for k in range(74))
        entry = b'\x48\x89\x7c\x24\x10'
        for k in range(packet.SLOTS):
            entry += b'\x48\x8d\x05' + struct.pack('<i', 0)
            entry += b'\x48\x89\x84\x24' + struct.pack('<i', 0x18 + 0x10 * k)
            if k:
                entry += b'\x48\x8b\x87' + struct.pack('<i', (k + 15) * 8)
                entry += b'\x48\x89\x84\x24' + struct.pack('<i', 0x10 + 0x10 * k)
        codes = {packet.BUILDER_TABLE[0]: builder, packet.ENTRY_TABLE[0]: entry}
        with mock.patch.object(packet, 'read_va', lambda data, va, n: codes[va]):
            self.assertEqual(packet.builder_pointers(b'xx'), [k * 8 for k in range(74)])
            entries = packet.entry_table(b'xx')
            self.assertEqual(len(entries), 59)
            self.assertEqual(entries[1][0], 16)
            for fn in (packet.builder_pointers, packet.entry_table):
                with self.assertRaises(ValueError):
                    fn(bytearray(b'xx'))
        rel = dict(packet.RELOCATIONS)
        rel[0x1018] = 0x2000
        rel[0x1020] = 0x3000
        pointers = packet.GROUP + packet.ENTRY_FIELDS
        entries = [(None, 0x1000)] + [(k + 15, 0x1000) for k in range(1, packet.SLOTS)]
        with mock.patch.object(packet, 'fixed', lambda *a: None), \
                mock.patch.object(packet, 'relative_relocations', lambda data: rel), \
                mock.patch.object(packet, 'builder_pointers', lambda data: pointers), \
                mock.patch.object(packet, 'entry_table', lambda data: entries), \
                mock.patch.object(packet, 'read_va',
                                  lambda data, va, n: bytes(n) if n == 8 else struct.pack('<QQ', 8, 8)):
            self.assertEqual(len(packet.bind(b'xx')['slots']), 59)
            with self.assertRaises(ValueError):
                packet.bind(bytearray(b'xx'))


class MalformedTableControls(unittest.TestCase):
    def test_truncated_tables_refuse_with_value_error(self):
        import struct
        from unittest import mock
        def entry(code):
            with mock.patch.object(packet, 'read_va', lambda d, va, n: code):
                return packet.entry_table(b'xx')
        def builder(code):
            with mock.patch.object(packet, 'read_va', lambda d, va, n: code):
                return packet.builder_pointers(b'xx')
        for fn, code in ((entry, b'\x48'), (entry, b'\x48\x89\x7c\x24\x10'),
                         (entry, b'\x48\x89\x84\x24' + struct.pack('<i', 0x18)),
                         (builder, b'\x49\x8d\x87\x01')):
            with self.assertRaises(ValueError):
                fn(code)
        with self.assertRaises(ValueError):
            packet.render([1, 2])
        with self.assertRaises(ValueError):
            packet.render({'a': b'x'})
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')


class ExactStoreRowsTest(unittest.TestCase):
    def _builder(self, stores):
        import struct
        from unittest import mock
        out = b''
        for idx, val in stores:
            out += b'\x49\x8d\x87' + struct.pack('<i', val)
            out += b'\x48\x89\x84\x24' + struct.pack('<i', 0x128 + 8 * idx)
        with mock.patch.object(packet, 'read_va', lambda d, va, n: out):
            return packet.builder_pointers(b'xx')

    def _entry(self, extra=b''):
        import struct
        from unittest import mock
        out = b'\x48\x89\x7c\x24\x10'
        out += b'\x48\x8d\x05' + struct.pack('<i', 0x100)
        out += b'\x48\x89\x44\x24\x18'
        for k in range(1, 59):
            out += b'\x4c\x8b\x9f' + struct.pack('<i', 8 * (k + 15))
            out += b'\x48\x8d\x05' + struct.pack('<i', 0x100)
            out += b'\x4c\x89\x9c\x24' + struct.pack('<i', 0x10 + 0x10 * k)
            out += b'\x48\x89\x84\x24' + struct.pack('<i', 0x18 + 0x10 * k)
        with mock.patch.object(packet, 'read_va', lambda d, va, n: out + extra):
            return packet.entry_table(b'xx')

    def test_builder_stores(self):
        full = [(i, i * 8) for i in range(74)]
        self.assertEqual(self._builder(full), [i * 8 for i in range(74)])
        with self.assertRaises(ValueError):
            self._builder(full + [(5, 999)])
        with self.assertRaises(ValueError):
            self._builder([(i, -8 if i == 3 else i * 8) for i in range(74)])

    def test_entry_stores(self):
        import struct
        self.assertEqual(len(self._entry()), 59)
        with self.assertRaises(ValueError):
            self._entry(b'\x48\x89\x7c\x24\x10')
        with self.assertRaises(ValueError):
            self._entry(b'\x48\x89\x84\x24' + struct.pack('<i', 0x999))


class AbciHashSlotsRenderCycleTest(unittest.TestCase):
    def test_cyclic_evidence_refuses(self):
        # Cyclic exact dicts/lists recursed in render's check()
        # until RecursionError; exact acyclic evidence (including a
        # shared sub-record) renders the same.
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



class AbciHashSlotsSurrogateRenderTest(unittest.TestCase):
    def test_render_refuses_surrogate_text(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 instead of refusing.
        self.assertEqual(packet.render({'a': 'x'}),
                         b'{\n  "a": "x"\n}\n')
        for bad in ({'a': '\ud800'}, {'\ud800': 1}, {'a': {'b': '\udfff'}}):
            with self.assertRaises(ValueError):
                packet.render(bad)


if __name__ == '__main__':
    unittest.main()
