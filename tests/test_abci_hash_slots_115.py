"""Node #115 abci hash input slots. Mutations stay in a copied image."""
import struct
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


class ExactRecordTests(unittest.TestCase):
    """Malformed evidence records are refused cleanly, never credited or leaked."""

    POINTERS = packet.GROUP + packet.ENTRY_FIELDS
    VT_BASE = 0x700000

    @classmethod
    def _vtables(cls, shares=14):
        # 59 entries, 45 distinct vtables (14 consecutive shares), as in the packet
        vt, nxt = [], cls.VT_BASE
        step = 4 if shares == 14 else 3
        share_at = {step * j for j in range(1, shares + 1)}
        for k in range(59):
            if k in share_at:
                vt.append(vt[-1])
            else:
                vt.append(nxt)
                nxt += 0x100
        return vt

    @classmethod
    def _builder_stream(cls, mutate=None):
        def lea(d):
            return b'\x49\x8d\x87' + struct.pack('<i', d)

        def store(slot, r15=False):
            return (b'\x4c\x89\xbc\x24' if r15 else b'\x48\x89\x84\x24') + struct.pack('<i', slot)

        base = packet.POINTER_BASE
        code = store(base, r15=True)
        if mutate == 'duplicate':
            for k in range(1, 5):
                code += lea(cls.POINTERS[k]) + store(base + 8 * k)
            code += lea(cls.POINTERS[5]) + store(base + 8 * 5)
            code += lea(0x9999) + store(base + 8 * 5)
            for k in range(6, 65):
                code += lea(cls.POINTERS[k]) + store(base + 8 * k)
            for k in range(65, 74):
                code += store(base + 8 * k, r15=True)
            for _ in range(6):
                code += store(base, r15=True)
            return code
        for k in range(1, 74):
            if mutate == 'reuse' and k == 6:
                code += store(base + 8 * k)  # reuses index 5's lea value
                continue
            if mutate == 'trailing-lea' and k == 73:
                code += store(base + 8 * k, r15=True) + lea(cls.POINTERS[k])
                continue
            code += lea(cls.POINTERS[k]) + store(base + 8 * k)
        if mutate == 'reuse':
            code += lea(0x7777)
        return code

    @classmethod
    def _entry_stream(cls, mutate=None, shares=14):
        lo = packet.ENTRY_TABLE[0]
        vt = cls._vtables(shares)

        def lea_rcx(target, pos):
            return b'\x48\x8d\x0d' + struct.pack('<i', target - (lo + pos + 7))

        def mov_rdi(disp):
            return b'\x48\x8b\x87' + struct.pack('<i', disp)

        def store(disp, reg=0):
            if -128 <= disp <= 127:
                return bytes([0x48, 0x89, 0x40 | (reg << 3) | 4, 0x24]) + struct.pack('<b', disp)
            return bytes([0x48, 0x89, 0x80 | (reg << 3) | 4, 0x24]) + struct.pack('<i', disp)

        code = b'\x48\x89\x7c\x24\x10'
        rcx = None
        for k in range(packet.SLOTS):
            if k:
                code += mov_rdi((k + 15) * 8) + store(0x10 + 0x10 * k, 0)
            if mutate == 'unset-register' and k == 10:
                code += store(0x18 + 0x10 * k, 2)  # rdx was never loaded
                code += lea_rcx(vt[k], len(code))
                rcx = vt[k]
                continue
            if rcx != vt[k]:
                code += lea_rcx(vt[k], len(code))
                rcx = vt[k]
            if mutate == 'missing' and k == 10:
                continue
            code += store(0x18 + 0x10 * k, 1)
            if mutate == 'duplicate' and k in (3, 10, 11):
                code += store(0x18 + 0x10 * k, 1)
        if mutate == 'missing':
            code += store(0x500, 1)
        elif mutate == 'extra':
            code += store(0x7f, 1) + store(0x500, 1) + store(0x510, 1)
        elif mutate == 'duplicate-array':
            code += b'\x48\x89\x7c\x24\x10' + store(0x500, 1) + store(0x510, 1)
        return code

    def setUp(self):
        import freeze_snapshot_115
        self._freeze = freeze_snapshot_115
        self._saved = {n: getattr(packet, n) for n in ('read_va', 'relative_relocations')}
        self._saved_freeze_read = freeze_snapshot_115.read_va
        self._builder = self._builder_stream()
        self._entry = self._entry_stream()
        vt = self._vtables()
        rel = dict(packet.RELOCATIONS)
        for j, v in enumerate(sorted(set(vt))):
            rel[v + 0x18] = 0x1600000 + j
            rel[v + 0x20] = 0x1700000 + j
        self._rel = rel
        self._install()

    def tearDown(self):
        for n, v in self._saved.items():
            setattr(packet, n, v)
        self._freeze.read_va = self._saved_freeze_read

    def _install(self):
        builder, entry = self._builder, self._entry
        vt = set(self._vtables())

        def genuine_bytes(data, va, n):
            if va in packet.FIXED:
                return bytes.fromhex(packet.FIXED[va])[:n].ljust(n, b'\x00')
            if va == packet.BUILDER_TABLE[0]:
                return builder[:n]
            if va == packet.ENTRY_TABLE[0]:
                return entry[:n]
            if va - 8 in vt and n == 16:
                return struct.pack('<QQ', 0x20, 8)
            return b'\x00' * n

        packet.read_va = genuine_bytes
        self._freeze.read_va = genuine_bytes
        packet.relative_relocations = lambda d: dict(self._rel)

    def test_genuine_bind(self):
        result = packet.bind(b'x' * 64)
        self.assertEqual(len(result['slots']), 59)
        self.assertEqual(result['entry_table']['distinct_vtables'], 45)
        self.assertEqual([int(s['box_field'], 16) for s in result['slots'][1:]],
                         packet.ENTRY_FIELDS)
        self.assertEqual(result['sha256'], packet.SHA256)
        self.assertFalse(result['gates_changed'])
        self.assertEqual(packet.builder_pointers(b'x'), self.POINTERS)

    def test_builder_refuses_reused_lea(self):
        self._builder = self._builder_stream('reuse')
        self._install()
        with self.assertRaises(ValueError):
            packet.builder_pointers(b'x')

    def test_builder_refuses_duplicate_store(self):
        self._builder = self._builder_stream('duplicate')
        self._install()
        with self.assertRaises(ValueError):
            packet.builder_pointers(b'x')

    def test_builder_refuses_unconsumed_lea(self):
        self._builder = self._builder_stream('trailing-lea')
        self._install()
        with self.assertRaises(ValueError):
            packet.builder_pointers(b'x')

    def test_entry_refuses_missing_store(self):
        self._entry = self._entry_stream('missing')
        self._install()
        with self.assertRaises(ValueError):
            packet.entry_table(b'x')

    def test_entry_refuses_duplicate_store(self):
        # 17 vtable shares keep the mutated window exact at 1623 bytes
        self._entry = self._entry_stream('duplicate', shares=17)
        self._install()
        with self.assertRaises(ValueError):
            packet.entry_table(b'x')

    def test_entry_refuses_unset_register_store(self):
        self._entry = self._entry_stream('unset-register')
        self._install()
        with self.assertRaises(ValueError):
            packet.entry_table(b'x')

    def test_entry_refuses_extra_stores(self):
        self._entry = self._entry_stream('extra', shares=17)
        self._install()
        with self.assertRaises(ValueError):
            packet.entry_table(b'x')
        self._entry = self._entry_stream('duplicate-array', shares=17)
        self._install()
        with self.assertRaises(ValueError):
            packet.entry_table(b'x')

    def test_incomplete_instructions_refused_cleanly(self):
        self._builder = b'\x49\x8d\x87\x01\x02'
        self._install()
        with self.assertRaises(ValueError):
            packet.builder_pointers(b'x')
        self._builder = self._builder_stream()
        self._entry = b'\x48'
        self._install()
        with self.assertRaises(ValueError):
            packet.entry_table(b'x')
        self._entry = b'\x48\x8d\x05\x01'
        self._install()
        with self.assertRaises(ValueError):
            packet.entry_table(b'x')


if __name__ == '__main__':
    unittest.main()
