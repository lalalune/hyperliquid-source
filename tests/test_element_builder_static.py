import struct
import tempfile
import unittest
from pathlib import Path

import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

import element_builder_static as m
from artifacts import ROOT

PACKET_DIR = ROOT / 'research/work-items' / m.PACKET_ID
GENERATED = ('records.json', 'frames.txt') + tuple(
    m._export_name(name, body['range'][0], body['range'][1])
    for name, body in m.BODIES.items())


def _flip(data, va):
    for sec in m.sections(data):
        if sec['type'] != 8 and sec['address'] <= va < sec['address'] + sec['size']:
            off = sec['offset'] + (va - sec['address'])
            return data[:off] + bytes((data[off] ^ 1,)) + data[off + 1:]
    raise AssertionError(f'no file-backed section covers {va:#x}')


def _rela_addend_va(data, slot):
    for sec in m.sections(data):
        if sec['type'] != 4:
            continue
        blob = data[sec['offset']:sec['offset'] + sec['size']]
        for i in range(0, len(blob) - 23, 24):
            r_offset, _r_info, _r_addend = struct.unpack_from('<QQq', blob, i)
            if r_offset == slot:
                return sec['address'] + i + 16
    raise AssertionError('slot relocation not found')


class ElementBuilderStaticTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        cls.records = m.analyze(cls.data)

    def test_committed_artifacts_regenerate_byte_for_byte(self):
        with tempfile.TemporaryDirectory() as tmp:
            m.generate(self.data, tmp)
            for name in GENERATED:
                self.assertEqual((PACKET_DIR / name).read_bytes(),
                                 (Path(tmp) / name).read_bytes(), name)

    def test_generate_authenticates_before_writing(self):
        flipped = _flip(self.data, m.BODIES['wrap_a']['range'][0])
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(m.PacketError, 'artifact SHA-256 mismatch'):
                m.generate(flipped, tmp)

    def test_counters(self):
        counters = self.records['counters']
        self.assertEqual(counters, m.EXPECTED)
        self.assertEqual(counters['bodies'], 21)
        self.assertEqual(counters['rows'], 5506)
        self.assertEqual(counters['field_stores'], 0)
        self.assertEqual(counters['element_other_stores'], 0)
        self.assertEqual(
            counters['stores_at_eight_displacements_nonstack'], 0)
        self.assertEqual(counters['head_stores'], 21)
        self.assertEqual(counters['memcpy_whole_element_0xb0'], 22)
        self.assertEqual(counters['memcpy_tail_0xa8'], 51)
        self.assertEqual(counters['memmove_element_shifts'], 15)
        self.assertEqual(counters['alloc_leaf_0x7f8'], 15)
        self.assertEqual(counters['alloc_internal_0x858'], 12)
        self.assertEqual(counters['sibling_e8_sites'], 99)
        self.assertEqual(counters['driver_caller_sites'], 13)

    def test_wrap_mutation_fails_its_digest(self):
        with self.assertRaisesRegex(
                AssertionError, 'wrap_a differs from its pinned digest'):
            m.analyze(_flip(self.data, m.BODIES['wrap_a']['range'][0]))

    def test_giant_mutation_fails_its_digest(self):
        with self.assertRaisesRegex(
                AssertionError, 'giant_b1 differs from its pinned digest'):
            m.analyze(_flip(self.data, m.BODIES['giant_b1']['range'][0]))

    def test_pinned_row_check_catches_text_drift(self):
        secs = m.sections(self.data)
        rows = m._decode(self.data, secs,
                         *m.BODIES['caller_b2']['range'])
        pins = dict(m.PINNED_ROWS['caller_b2'])
        addr = sorted(pins)[0]
        pins[addr] = (pins[addr][0], 'tampered text')
        with self.assertRaisesRegex(
                AssertionError, 'caller_b2 instruction at .* differs'):
            m._check_pins(rows, pins, 'caller_b2')

    def test_alloc_slot_relocation_mutation_fails(self):
        va = _rela_addend_va(self.data, m.ALLOC_SLOT)
        with self.assertRaises(AssertionError):
            m.analyze(_flip(self.data, va))

    def test_alloc_slot_content_mutation_fails(self):
        with self.assertRaisesRegex(
                AssertionError, 'slot 0x64df480 initialised content is not zero'):
            m.analyze(_flip(self.data, m.ALLOC_SLOT))

    def test_verdict_shapes(self):
        self.assertEqual(set(self.records['field_verdicts']),
                         {'0x40', '0x58', '0x60', '0x78',
                          '0x80', '0x88', '0x90', '0x98'})
        self.assertEqual(self.records['slots']['alloc']['rela_addend'],
                         '0x6355830')
        self.assertEqual(self.records['slots']['memcpy']['symbol'], 'memcpy')
        self.assertEqual(self.records['slots']['memmove']['symbol'],
                         'memmove')
        self.assertEqual(self.records['slots']['dealloc']['rela_addend'],
                         '0x635de30')
        self.assertEqual(len(self.records['call_graph']['wrap_b']), 2)
        self.assertEqual(len(self.records['call_graph']['giant_a1']), 1)
        self.assertEqual(len(self.records['call_graph']['giant_b3']), 2)
        boundary = self.records['boundary']['driver_callers']
        self.assertEqual(len(boundary['caller_a']), 1)
        self.assertEqual(len(boundary['caller_b1']), 10)
        self.assertEqual(len(boundary['caller_b2']), 1)
        self.assertEqual(len(boundary['caller_c']), 1)
        self.assertEqual(self.records['layouts']['node']['count'],
                         'node + 0x7f2 (u16)')
        self.assertEqual(self.records['layouts']['flat']['stride'], '0xb8')
        census = self.records['insertion_census']
        self.assertEqual(len(census), 19)
        for name, entry in census.items():
            self.assertEqual(entry['field_stores'], [], name)
            self.assertEqual(
                entry['stores_at_eight_displacements_nonstack'], 0, name)


class ExactShapeTests(unittest.TestCase):
    def test_inexact_shapes_refused(self):
        class LyingBytes(bytes): pass
        class AliasStr(str): pass
        class AliasDict(dict): pass
        class AliasList(list): pass
        sec = {'name': '.text', 'type': 1, 'flags': 6,
               'address': 0x1000, 'offset': 0, 'size': 4}
        rows = {0x1000: ('90', 'nop')}
        for make in (lambda: m._hx(True),
                     lambda: m._section_bytes(LyingBytes(b'1234'), [sec], 0x1000, 0x1002),
                     lambda: m._section_bytes(b'1234', AliasList([sec]), 0x1000, 0x1002),
                     lambda: m._section_bytes(b'1234', [AliasDict(sec)], 0x1000, 0x1002),
                     lambda: m._section_bytes(b'1234', [dict(sec, offset=True)], 0x1000, 0x1002),
                     lambda: m._digest(b'1234', [sec], True, 0x1002),
                     lambda: m._check_pins(AliasDict(rows), rows, 'x'),
                     lambda: m._check_pins({True: ('90', 'nop')}, rows, 'x'),
                     lambda: m._check_pins({0x1000: ['90', 'nop']}, rows, 'x'),
                     lambda: m._check_pins(rows, rows, AliasStr('x')),
                     lambda: m._rela_entries(LyingBytes(b'x'), [sec]),
                     lambda: m._dynsym_name(b'x', [sec], True),
                     lambda: m._slot_fact(b'x', [sec], AliasList([]), 0x1000, 8),
                     lambda: m._slot_fact(b'x', [sec], [[1, 2, 3, 4]], 0x1000, 8),
                     lambda: m._slot_fact(b'x', [sec], [(1, True, 3, 4)], 0x1000, 8),
                     lambda: m._slot_fact(b'x', [sec], [], True, 8),
                     lambda: m._slot_fact(b'x', [sec], [], 0x1000, 8, want_sym=AliasStr('memcpy')),
                     lambda: m._base_mnem(AliasStr('movq')),
                     lambda: m._reg_of(AliasStr('%rax')),
                     lambda: m._parse_mem(AliasStr('0x8(%rax)')),
                     lambda: m._split_ops(AliasStr('mov %rax,%rbx')),
                     lambda: m._e8_callers(b'x', [sec], AliasList([]), {}),
                     lambda: m._e8_callers(b'x', [sec], [], AliasDict({})),
                     lambda: m._e8_callers(b'x', [sec], [], {True: 'x'}),
                     lambda: m.analyze(LyingBytes(b'x')),
                     lambda: m._export_name(AliasStr('a'), 1, 2),
                     lambda: m._export_name('a', True, 2),
                     lambda: m.generate(LyingBytes(b'x'), 'out'),
                     lambda: m.main(AliasList(['x', 'generate', 'out'])),
                     lambda: m.main(['x', 'generate', AliasStr('out')])):
            with self.assertRaises((TypeError, ValueError)):
                make()
        self.assertEqual(m._section_bytes(b'1234', [sec], 0x1000, 0x1002), b'12')
        self.assertEqual(m._check_pins(rows, dict(rows), 'x'), rows)
        self.assertEqual(m._base_mnem('movq'), 'mov')
        self.assertEqual(m._reg_of('%rax'), 'rax')
        self.assertEqual(m._split_ops('mov %rax,%rbx'), ('mov', ['%rax', '%rbx']))
        self.assertEqual(m._export_name('a', 1, 2), 'a_full_body_1_2_objdump.txt')

if __name__ == '__main__':
    unittest.main()
