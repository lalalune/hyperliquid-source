"""Focused static and synthetic controls for the node 115 result path."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import abci_result_digest115 as m
from elf_index import sections, unwind_index
from fde_extents import eh_frame_records

MASK = (1 << 64) - 1
ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)


def reference_round_constants():
    """Generate Keccak iota constants from the independent 8-bit LFSR rule."""
    lfsr = 1
    constants = []
    for _ in range(24):
        word = 0
        for j in range(7):
            if lfsr & 1:
                word ^= 1 << ((1 << j) - 1)
            lfsr = ((lfsr << 1) ^ (0x71 if lfsr & 0x80 else 0)) & 0xff
        constants.append(word)
    return constants


def rol(value, count):
    return ((value << count) | (value >> (64 - count))) & MASK if count else value


def synthetic_keccak256(message):
    """Independent mathematical model, not execution of any target instruction."""
    rate = 136
    padded = bytearray(message)
    padded.append(1)
    padded.extend(bytes((-len(padded)) % rate))
    padded[-1] ^= 0x80
    state = [0] * 25
    for offset in range(0, len(padded), rate):
        block = padded[offset:offset + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[i * 8:i * 8 + 8], 'little')
        for rc in reference_round_constants():
            parity = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
                      for x in range(5)]
            for x in range(5):
                d = parity[(x - 1) % 5] ^ rol(parity[(x + 1) % 5], 1)
                for y in range(5):
                    state[x + 5 * y] ^= d
            rotated = [0] * 25
            for x in range(5):
                for y in range(5):
                    rotated[y + 5 * ((2 * x + 3 * y) % 5)] = rol(state[x + 5 * y], ROT[x][y])
            for y in range(5):
                for x in range(5):
                    state[x + 5 * y] = rotated[x + 5 * y] ^ (
                        (~rotated[(x + 1) % 5 + 5 * y]) & rotated[(x + 2) % 5 + 5 * y])
            state[0] ^= rc
    return b''.join(v.to_bytes(8, 'little') for v in state)[:32]


class StaticEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Missing artifacts are test errors, never skips.
        cls.data = bytearray(m.TARGET.read_bytes())
        cls.secs, cls.indices = unwind_index(cls.data)
        _, cls.fdes = eh_frame_records(cls.data, cls.secs)
        cls.artifacts = m.analyze(cls.data)
        cls.facts = json.loads(cls.artifacts['facts.json'])
        cls.schema = cls.facts['serializer']

    def test_target_and_inventory(self):
        self.assertEqual(hashlib.sha256(self.data).hexdigest(), m.DIGEST)
        summary = json.loads(self.artifacts['summary.json'])
        self.assertEqual(summary['selected_fde_count'], 15)
        self.assertEqual(summary['round_constant_count'], 24)
        self.assertEqual(summary['context_window_count'], 21)
        self.assertEqual(summary['literal_count'], 3)

    def test_bad_digest_has_no_output(self):
        with tempfile.TemporaryDirectory() as td:
            destination = Path(td) / 'evidence'
            self.data[0] ^= 1
            try:
                with self.assertRaisesRegex(ValueError, 'SHA-256'):
                    m.generate(self.data, destination)
            finally:
                self.data[0] ^= 1
            self.assertFalse(destination.exists())

    def test_truncated_input_is_rejected_before_output(self):
        with tempfile.TemporaryDirectory() as td:
            destination = Path(td) / 'evidence'
            with self.assertRaisesRegex(ValueError, 'SHA-256'):
                m.generate(self.data[:-1], destination)
            self.assertFalse(destination.exists())

    def test_every_pinned_window_detects_byte_corruption(self):
        for label, _, start, _, _ in m.WINDOWS:
            off = m.map_range(self.secs, start, 1, True)
            self.data[off] ^= 1
            try:
                with self.subTest(window=label), self.assertRaises(ValueError):
                    m.validate_windows(self.data, self.secs)
            finally:
                self.data[off] ^= 1

    def test_body_corruption_outside_selected_window_is_detected(self):
        # The last byte of this FDE is outside its selected windows.
        _, _, end, _ = m.FUNCTIONS[0]
        off = m.map_range(self.secs, end - 1, 1, True)
        self.data[off] ^= 1
        try:
            with self.assertRaisesRegex(ValueError, 'extent hash'):
                m.function_records(self.data, self.secs, self.indices, self.fdes)
        finally:
            self.data[off] ^= 1

    def test_fde_extent_mismatch_is_rejected(self):
        start = m.FUNCTIONS[0][1]
        changed = [dict(f) if f['start'] == start else f for f in self.fdes]
        next(f for f in changed if f['start'] == start)['end'] -= 1
        with self.assertRaisesRegex(ValueError, 'FDE/header'):
            m.function_records(self.data, self.secs, self.indices, changed)

    def test_foreign_overlapping_fde_is_rejected(self):
        start = m.FUNCTIONS[0][1]
        other = {'start': start + 1, 'end': start + 3, 'fde': 0xffff, 'cie': 0, 'lsda': None}
        with self.assertRaisesRegex(ValueError, 'overlaps'):
            m.function_records(self.data, self.secs, self.indices, self.fdes + [other])

    def test_selected_unwind_header_link_mismatch_is_rejected(self):
        start = m.FUNCTIONS[0][1]
        changed = [dict(e) if e['start'] == start else e for e in self.indices]
        next(e for e in changed if e['start'] == start)['fde'] += 4
        with self.assertRaisesRegex(ValueError, 'FDE/header'):
            m.function_records(self.data, self.secs, changed, self.fdes)

    def test_section_mapping_rejects_nobits_ambiguity_and_boundaries(self):
        section = {'type': 1, 'flags': 4, 'address': 100, 'offset': 20, 'size': 10}
        self.assertEqual(m.map_range([section], 109, 1, True), 29)
        for address, size in ((99, 1), (109, 2), (100, 0), (-1, 1)):
            with self.subTest(address=address, size=size), self.assertRaises(ValueError):
                m.map_range([section], address, size, True)
        nobits = dict(section, type=8)
        with self.assertRaises(ValueError):
            m.map_range([nobits], 100, 1)
        with self.assertRaises(ValueError):
            m.map_range([section, dict(section)], 100, 1)
        with self.assertRaises(ValueError):
            m.map_range([dict(section, flags=2)], 100, 1, True)

    def test_relocation_duplicate_wrong_type_and_truncation(self):
        good = struct.pack('<QQq', 0x100, 8, 0x200)
        desc = {'type': 4, 'offset': 0, 'size': len(good)}
        self.assertEqual(m.read_relative_relocations(good, desc, {0x100: 0x200})[0x100]['addend'], 0x200)
        for payload, sec, expected in (
            (good + good, dict(desc, size=48), {0x100: 0x200}),
            (struct.pack('<QQq', 0x100, 7, 0x200), desc, {0x100: 0x200}),
            (struct.pack('<QQq', 0x100, (1 << 32) | 8, 0x200), desc, {0x100: 0x200}),
            (good[:-1], desc, {0x100: 0x200}),
            (good, dict(desc, size=23), {0x100: 0x200}),
            (good, desc, {0x100: 0x201}),
            (good, desc, {0x101: 0x200}),
            (good, dict(desc, type=8), {0x100: 0x200}),
        ):
            with self.subTest(payload=payload.hex(), size=sec['size'], expected=expected), self.assertRaises(ValueError):
                m.read_relative_relocations(payload, sec, expected)

    def test_wrong_transfer_opcode_is_rejected(self):
        site = 0x4e36b48
        off = m.map_range(self.secs, site, 1, True)
        self.data[off] = 0xe9
        try:
            with self.assertRaisesRegex(ValueError, 'opcode'):
                m.relative_target(self.data, self.secs, site, 'e8')
        finally:
            self.data[off] = 0xe8

    def test_wrong_branch_opcode_is_rejected(self):
        site = 0x5a6ec82
        off = m.map_range(self.secs, site, 1, True)
        self.data[off] = 0x77
        try:
            with self.assertRaisesRegex(ValueError, 'opcode'):
                m.branch_target(self.data, self.secs, site, '76')
        finally:
            self.data[off] = 0x76

    def test_periodic_predicate_against_remainder_and_neighbours(self):
        pred = self.facts['period_predicate']
        multiplier, limit = int(pred['multiplier'], 16), int(pred['unsigned_limit'], 16)
        self.assertEqual(multiplier * pred['period'] & MASK, 1)
        self.assertEqual(limit, MASK // pred['period'])
        values = list(range(100_000)) + list(range(MASK - 100_000, MASK + 1))
        for k in (0, 1, 2, 99, 10000, MASK // 11 - 1, MASK // 11):
            values.extend(v for v in (11 * k - 1, 11 * k, 11 * k + 1) if 0 <= v <= MASK)
        for value in values:
            self.assertEqual(m.is_periodic(value, multiplier, limit), value % 11 == 0, value)
        with self.assertRaises(ValueError):
            m.is_periodic(-1, multiplier, limit)
        with self.assertRaises(ValueError):
            m.is_periodic(1 << 64, multiplier, limit)
        self.assertNotEqual(m.is_periodic(11, multiplier ^ 1, limit), 11 % 11 == 0)

    def test_array_header_boundaries(self):
        cases = {
            0: '90', 1: '91', 15: '9f', 16: 'dc0010', 17: 'dc0011',
            65535: 'dcffff', 65536: 'dd00010000', 0xffffffff: 'ddffffffff',
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(m.header_bytes(value, self.schema).hex(), expected)
        for invalid in (-1, 1 << 32):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                m.header_bytes(invalid, self.schema)

    def test_array_header_negative_control(self):
        bad = dict(self.schema, array16_marker=self.schema['array16_marker'] ^ 1)
        self.assertNotEqual(m.header_bytes(16, bad), bytes.fromhex('dc0010'))

    def test_postblock_collection_layout(self):
        item = self.facts['postblock_state_collection']
        self.assertEqual(item['callback_subobject_offset'], 0x2a0)
        self.assertEqual(item['owner_state_slot_offset'], 0xb00)
        self.assertEqual((item['owner_guard_offset'], item['owner_guard_value']), (0x128, 1000000000))
        self.assertEqual((item['first_state_container_offset'], item['second_state_container_offset']),
                         (0x1a48, 0x1940))
        self.assertEqual((item['first_source_stride'], item['second_source_stride']), (32, 80))
        self.assertEqual((item['first_collected_stride'], item['second_collected_stride']), (32, 64))
        self.assertEqual((item['first_watermark_in_callback'], item['second_watermark_in_callback']),
                         (0x570, 0x578))
        self.assertEqual(item['callback_subobject_offset'] + item['first_watermark_in_subobject'],
                         item['first_watermark_in_callback'])
        self.assertEqual(item['callback_subobject_offset'] + item['second_watermark_in_subobject'],
                         item['second_watermark_in_callback'])

    def test_postblock_watermark_prefix_models(self):
        # Synthetic model for the second stream; the first stream corresponds
        # to all rows being present. Later keys are not considered after stop.
        def update(old, rows):
            selected = []
            for key, present in rows:
                if key <= old:
                    break
                if present:
                    selected.append(key)
            return max(selected, default=old)
        cases = [
            (10, [], 10),
            (10, [(10, True), (99, True)], 10),
            (10, [(12, True), (15, True), (10, True), (99, True)], 15),
            (10, [(15, False), (12, True), (11, False)], 12),
            (10, [(15, False), (12, False)], 10),
            (MASK, [(MASK, True)], MASK),
            (MASK - 2, [(MASK, True), (MASK - 1, True)], MASK),
        ]
        for old, rows, expected in cases:
            with self.subTest(old=old, rows=rows):
                self.assertEqual(update(old, rows), expected)
        self.assertNotEqual(update(10, [(12, True), (9, True), (99, True)]), 99)
        self.assertNotEqual(update(10, [(15, False)]), 15)

    def test_unequal_qword_order_selects_larger_key(self):
        # The two comparators' first-key bytes produce -1, 0, or 1. The
        # remaining tie-breaker can change which row wins, not its first key.
        for left in (0, 1, 11, 1 << 63, MASK):
            for right in (0, 1, 11, 1 << 63, MASK):
                order = int(left > right) - int(left < right)
                chosen = right if order <= 0 else left
                self.assertEqual(chosen, max(left, right))

    def test_context_to_result_offsets(self):
        flow = self.facts['height_handoff']
        self.assertEqual(flow['owner_state_slot_offset'], 0xb00)
        self.assertEqual(flow['expanded_state_height_offset'], 0x28)
        self.assertEqual(flow['upper_stack_height_offset'] - flow['upper_stack_record_base'],
                         flow['outer_result_height_offset'])
        self.assertEqual(flow['worker_height_load_stack_offset'] - flow['worker_output_stack_base'],
                         flow['outer_result_height_offset'])
        self.assertEqual(flow['outer_result_height_offset'], 0x18)
        self.assertEqual(flow['worker_vector_save_stack_offset'], 0x180)

    def test_configuration_and_nested_projection(self):
        s = self.schema
        self.assertEqual(s['configuration_bytes'], '0004000100')
        self.assertEqual((s['vector_pointer_offset'], s['vector_count_offset']), (8, 16))
        self.assertEqual((s['outer_row_stride'], s['nested_row_stride']), (56, 64))
        self.assertEqual((s['nested_pointer_offset'], s['nested_count_offset']), (40, 48))
        self.assertEqual((s['identifier_input_bytes'], s['identifier_rendered_bytes']), (32, 66))
        self.assertEqual((s['identifier_prefix_hex'], s['identifier_alphabet'], s['string8_marker']),
                         ('3078', '0123456789abcdef', 0xd9))
        self.assertEqual(s['outer_row_pair_marker'], 0x92)
        self.assertEqual((s['response_optional_user_offset'], s['response_absent_user_marker']), (40, 0xc0))

    def test_static_round_constants_match_independent_lfsr(self):
        _, observed, _ = m.facts(self.data, self.secs)
        self.assertEqual(observed, reference_round_constants())
        self.assertNotEqual([observed[0] ^ 1] + observed[1:], reference_round_constants())

    def test_independent_keccak_model_known_vectors(self):
        self.assertEqual(synthetic_keccak256(b'').hex(),
                         'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470')
        self.assertEqual(synthetic_keccak256(b'abc').hex(),
                         '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45')
        self.assertNotEqual(synthetic_keccak256(b''), hashlib.sha3_256(b'').digest())
        self.assertEqual((self.facts['sponge']['rate_bytes'], self.facts['sponge']['domain_byte'],
                          self.facts['sponge']['output_bytes']), (136, 1, 32))

    def test_synthetic_empty_and_single_row_preimage(self):
        # Synthetic consequences of the checked serializer path; not target outputs.
        empty = m.header_bytes(0, self.schema)
        self.assertEqual(empty.hex(), self.schema['empty_outer_array_preimage_hex'])
        key = bytes(range(32))
        prefix = bytes([self.schema['outer_row_pair_marker'], 0xd9, 0x42])
        one = m.header_bytes(1, self.schema) + prefix + b'0x' + key.hex().encode('ascii') + m.header_bytes(0, self.schema)
        self.assertEqual(one.hex(), '9192d9423078' + key.hex().encode('ascii').hex() + '90')
        self.assertEqual(len(one), 71)
        self.assertNotEqual(synthetic_keccak256(empty), synthetic_keccak256(one))
        changed = one[:-2] + bytes([one[-2] ^ 1]) + one[-1:]
        self.assertNotEqual(synthetic_keccak256(one), synthetic_keccak256(changed))

    def test_historical_wrong_digest_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'historical artifact SHA-256'):
            m.check_historical(b'not the retired artifact')

    def test_outputs_are_deterministic_and_do_not_embed_host_paths(self):
        for data in self.artifacts.values():
            self.assertTrue(data.endswith(b'\n'))
            for name in (b'srv', b'mnt', b'tmp', b'home', b'root', b'opt'):
                self.assertNotIn(b'/' + name + b'/', data)
        self.assertEqual(self.artifacts['location.json'], m.encode_json(json.loads(self.artifacts['location.json'])))


import copy as _copy
import hashlib as _hashlib
import struct as _struct
from unittest import mock as _mock

def _sec(name, typ, flags, addr, off, size):
    return {'name': name, 'type': typ, 'flags': flags, 'address': addr, 'offset': off, 'size': size}

class _Img:
    def __init__(self, secs):
        self.secs = secs
        self.buf = bytearray(max(s['offset'] + s['size'] for s in secs))
    def off(self, va):
        for s in self.secs:
            if s['address'] <= va < s['address'] + s['size']:
                return s['offset'] + va - s['address']
        raise AssertionError(hex(va))
    def put(self, va, b):
        o = self.off(va)
        for i, x in enumerate(b):
            assert self.buf[o + i] in (0, x), (hex(va + i), self.buf[o + i], x)
            self.buf[o + i] = x
    def slice(self, va, n):
        o = self.off(va); return bytes(self.buf[o:o + n])
    def sha(self, va, n):
        return _hashlib.sha256(self.slice(va, n)).hexdigest()

def _build_digest(m):
    secs = [_sec('.rodata', 1, 2, 0x400000, 0, 0x80000), _sec('.text', 1, 6, 0x2e00000, 0x80000, 0x3300000),
            _sec('.data', 1, 3, 0x6400000, 0x3380000, 0x100000), _sec('.rela.dyn', 4, 2, 0x6600000, 0x3480000, 144)]
    im = _Img(secs)
    reqs = [(0x5a6ec67,'48b9a38b2ebae8a28b2e'),(0x5a6ec75,'48b9d145175d74d14517'),(0x4fcb86d,'498b8e000b0000'),
        (0x4fcb874,'4c8b7928'),(0x4fcb92a,'4c897c2468'),(0x4fcbb94,'0f28442450'),(0x5a6e96e,'488d6c2460'),
        (0x5a6ea43,'488b4424784889842420010000'),(0x5a6ed04,'488db42480010000'),(0x4e36b32,'488b4608488b5610'),
        (0x4e36b25,'c744240800040001c644240c00'),(0x4e36b55,'48b80400000000000080'),(0x4e36bd9,'48c78424f000000088000000'),
        (0x4e36be5,'66c78424f80000000100'),(0x4e36c1b,'ba20000000'),(0x531c1dc,'4983c438'),(0x531e3ae,'498b6c24284d8b642430'),
        (0x531e916,'49c1e406'),(0x531e27c,'c6043092'),(0x53229e2,'488d7c2420be42000000b9200000004531c0'),
        (0x2eabb62,'66c7073078'),(0x57cf88d,'b3d9'),(0x57cebae,'81fa000001000f92c034dd83fa100fb6c0bd90000000'),
        (0x548368b,'41807f280175'),(0x54836e5,'c60430c0'),(0x5cda816,'4883c2084881fac0000000'),
        (0x5a6e255,'488d83a0020000'),(0x4fc5d81,'488b1f4c8b6708488b4710'),(0x4fc5e69,'488db3000b0000'),
        (0x4fc5e59,'81bb2801000000ca9a3b'),(0x4fc5f4e,'81bb2801000000ca9a3b'),(0x4dfe700,'410fb6842460020000'),
        (0x4dfe9a0,'498b9c24d0020000498b8424d8020000'),(0x4dfe9dc,'498b81481a0000'),(0x4dfec9d,'498b8040190000'),
        (0x4dfeb83,'4883c1e0'),(0x4dfee2e,'4883c1b0'),(0x4dff3d1,'4983c520'),(0x4dff461,'4983c540'),
        (0x4dff3e3,'49898424d0020000'),(0x4dff473,'49898424d8020000'),(0x3c1353b,'4883f801')]
    for va, h in reqs: im.put(va, bytes.fromhex(h))
    for label, scope, site, kind, expected in m.TRANSFERS:
        op = {'e8': b'\xe8', 'e9': b'\xe9', 'ff15': b'\xff\x15'}[kind]
        im.put(site, op + _struct.pack('<i', expected - (site + len(op) + 4)))
    for label, scope, site, opcode, expected in m.BRANCHES:
        op = bytes.fromhex(opcode); width = 1 if len(op) == 1 else 4
        im.put(site, op + (expected - (site + len(op) + width)).to_bytes(width, 'little', signed=True))
    im.put(0x2eabb89, b'\x48\x8d\x05' + _struct.pack('<i', 0x470000 - 0x2eabb90))
    im.put(0x470000, b'0123456789abcdef')
    im.put(0x5cda7f0, b'\x4c\x8d\x05' + _struct.pack('<i', 0x471000 - 0x5cda7f7))
    for i in range(24): im.put(0x471000 + 8 * i, _struct.pack('<Q', 0x9e3779b97f4a7c15 + i))
    im.put(0x472000, b'l1/src/abci/state.rs')
    im.put(0x64767a8 + 8, _struct.pack('<QII', 20, 123, 37))
    im.put(0x3c1352f, b'\x48\x8d\x15' + _struct.pack('<i', 0x64767a8 - 0x3c13536))
    for ref_va, len_va, lit_va, lit in [(0x548366d, 0x5483674, 0x473000, b'user'), (0x5483707, 0x548370e, 0x473100, b'res'),
            (0x4e36c9d, 0x4e36cba, 0x473200, b'called `Result::unwrap()` on an `Err` value')]:
        im.put(ref_va, b'\x48\x8d\x35' + _struct.pack('<i', lit_va - (ref_va + 7)))
        im.put(len_va, b'\xba' + _struct.pack('<I', len(lit)))
        im.put(lit_va, lit)
    rows = [(slot, 8, 0x472000 if addend is None else addend) for slot, addend in m.SLOTS.items()] + [(0x64e9999, 8, 0x1234)]
    for i, (slot, info, addend) in enumerate(rows):
        im.put(0x6600000 + 24 * i, _struct.pack('<QQq', slot, info, addend))
    data = bytes(im.buf)
    windows = [(n, s, a, b, im.sha(a, b - a)) for n, s, a, b, _ in m.WINDOWS]
    functions = [(r, a, b, im.sha(a, b - a)) for r, a, b, _ in m.FUNCTIONS]
    indices = [{'index': i, 'start': a, 'fde': 0x900000 + 0x40 * i, 'section': '.text', 'next_index_upper_bound': b}
               for i, (r, a, b, _) in enumerate(m.FUNCTIONS)]
    indices.append({'index': 99, 'start': 0x2f00000, 'fde': 0x900f00, 'section': '.text', 'next_index_upper_bound': 0x2f00100})
    fdes = [{'fde': 0x900000 + 0x40 * i, 'cie': 0x8ff000, 'start': a, 'end': b, 'lsda': 0x8fe000 if i % 3 == 0 else None}
            for i, (r, a, b, _) in enumerate(m.FUNCTIONS)]
    fdes.append({'fde': 0x900f00, 'cie': 0x8ff000, 'start': 0x2f00000, 'end': 0x2f00100, 'lsda': None})
    hist = _Img(secs); hist.buf = bytearray(im.buf)
    hist.put(0x56dfc00, _struct.pack('<QII', 20, 107, 37))
    hist.put(0x3273856, b'\x48\x8d\x0d' + _struct.pack('<i', 0x56dfbf8 - 0x327385d))
    hist.put(0x3273871, bytes.fromhex('4983fd02'))
    hist.put(0x3272785, b'\xff\x15' + _struct.pack('<i', 0x57755a8 - 0x327278b))
    hist_secs = _copy.deepcopy(secs); hist_secs[3]['size'] = 48
    for i, (slot, addend) in enumerate([(0x56dfbf8, 0x472000), (0x57755a8, 0x3273810)]):
        o = hist.off(0x6600000 + 24 * i); hist.buf[o:o + 24] = _struct.pack('<QQq', slot, 8, addend)
    return {'data': data, 'secs': secs, 'indices': indices, 'fdes': fdes, 'windows': windows, 'functions': functions,
            'hist_data': bytes(hist.buf), 'hist_secs': hist_secs, 'img': im}



class ExactRecordTests(unittest.TestCase):
    """Malformed evidence records must be refused cleanly, never credited or leaked.

    Delegated ELF/FDE readers are stubbed with genuine-shaped records and the
    SHA-256 pins are set to the synthetic image, exactly as in the offline
    replica; the pre-existing suite needs the captured artifact.
    """

    @classmethod
    def setUpClass(cls):
        cls.g = _build_digest(m)
        cls.data = cls.g['data']

    def _patched(self, **over):
        g = self.g
        stack = _mock.patch.multiple(
            m, DIGEST=_hashlib.sha256(g['data']).hexdigest(),
            OLD_DIGEST=_hashlib.sha256(g['hist_data']).hexdigest(),
            WINDOWS=g['windows'], FUNCTIONS=g['functions'],
            sections=lambda data: _copy.deepcopy(over.get('sections', g['secs'])),
            unwind_index=lambda data: over.get('unwind', (_copy.deepcopy(g['secs']), _copy.deepcopy(g['indices']))),
            eh_frame_records=lambda data, secs=None: over.get('eh', ({}, _copy.deepcopy(g['fdes']))))
        return stack

    def test_genuine_records_still_pass(self):
        import tempfile
        with self._patched():
            files = m.analyze(self.data)
            summary = json.loads(files['summary.json'])
            self.assertEqual(summary['selected_fde_count'], 15)
            self.assertEqual(summary['literal_count'], 3)
            self.assertEqual(summary['relative_relocation_count'], 5)
            with _mock.patch.object(m, 'sections', lambda data: _copy.deepcopy(self.g['hist_secs'])):
                m.check_historical(self.g['hist_data'])
            schema = {'array_small_limit_exclusive': 16, 'array16_limit_exclusive': 65536,
                      'array_small_base': 0x90, 'array16_marker': 0xdc, 'array32_marker': 0xdd}
            self.assertEqual(m.header_bytes(15, schema), bytes([0x9f]))
            self.assertTrue(m.is_periodic(22, 0x2e8ba2e8ba2e8ba3, ((1 << 64) - 1) // 11))
            with tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp) / 'out'
                m.generate(bytearray(self.data), out)
                self.assertTrue((out / 'summary.json').exists())

    def test_malformed_sections_and_ranges_refused(self):
        secs = self.g['secs']
        with self._patched():
            low = [_sec('.low', 1, 6, 0, 0, 16)]
            with self.assertRaises(ValueError):
                m.map_range(low, True, 4)
            with self.assertRaises(ValueError):
                m.map_range(secs, 0x470000, True)
            with self.assertRaises(ValueError):
                m.map_range(tuple(secs), 0x470000, 4)
            with self.assertRaises(ValueError):
                m.map_range([{k: v for k, v in secs[0].items() if k != 'size'}] + secs[1:], 0x470000, 4)
            with self.assertRaises(ValueError):
                m.map_range([dict(secs[1], flags='x')] + [secs[0]], 0x4f1ec10, 4, True)
            with self.assertRaises(ValueError):
                m.map_range([dict(secs[0], address=4194304.0)] + secs[1:], 0x470000, 4)
            with self.assertRaises(ValueError):
                m.get(None, secs, 0x470000, 4)
            with self.assertRaises(ValueError):
                m.require(self.data, secs, 0x4f1ec10, b'\x90')

    def test_malformed_relocations_and_fdes_refused(self):
        g, secs, fdes, indices = self.g, self.g['secs'], self.g['fdes'], self.g['indices']
        relasec = next(s for s in secs if s['name'] == '.rela.dyn')
        with self._patched():
            with self.assertRaises(ValueError):
                m.read_relative_relocations(self.data, dict(relasec, type=4.0), m.SLOTS)
            with self.assertRaises(ValueError):
                m.read_relative_relocations(self.data, relasec, list(m.SLOTS))
            with self.assertRaises(ValueError):
                m.function_records(self.data, secs, indices, tuple(fdes))
            with self.assertRaises(ValueError):
                m.function_records(self.data, secs, indices,
                                   [dict(fdes[0], start=float(fdes[0]['start']))] + fdes[1:])
            with self.assertRaises(ValueError):
                m.function_records(self.data, secs, indices,
                                   [{k: v for k, v in fdes[0].items() if k != 'lsda'}] + fdes[1:])
            with self.assertRaises(ValueError):
                m.function_records(self.data, secs,
                                   [dict(indices[0], start=float(indices[0]['start']))] + indices[1:], fdes)
            with self.assertRaises(ValueError):
                m.transfer_records(self.data, secs, {})
            with self.assertRaises(ValueError):
                m.location_record(self.data, secs, {})

    def test_malformed_codecs_refused(self):
        secs = self.g['secs']
        schema = {'array_small_limit_exclusive': 16, 'array16_limit_exclusive': 65536,
                  'array_small_base': 0x90, 'array16_marker': 0xdc, 'array32_marker': 0xdd}
        with self._patched():
            with self.assertRaises(ValueError):
                m.branch_target(self.data, secs, m.BRANCHES[0][2], '')
            with self.assertRaises(ValueError):
                m.branch_target(self.data, secs, m.BRANCHES[0][2], b'\x74')
            with self.assertRaises(ValueError):
                m.is_periodic(11.0, 3, 5)
            with self.assertRaises(ValueError):
                m.is_periodic(True, 3, 5)
            with self.assertRaises(ValueError):
                m.header_bytes(True, schema)
            with self.assertRaises(ValueError):
                m.header_bytes(5, {k: v for k, v in schema.items() if k != 'array32_marker'})
            with self.assertRaises(ValueError):
                m.tsv('ab', [[1, 2]])
            with self.assertRaises(ValueError):
                m.tsv(['a'], [[1.5]])
            for bad in ({'a': float('nan')}, {'a': (1, 2)}, {1: 'x'}, [1]):
                with self.assertRaises(ValueError):
                    m.encode_json(bad)

    def test_entrypoints_refused(self):
        with self._patched():
            with self.assertRaises(ValueError):
                m.analyze('x')
            with self.assertRaises(ValueError):
                m.generate(self.data, 'x')
            with self.assertRaises(ValueError):
                m.check_historical('x')
        with self._patched(sections=tuple(self.g['secs'])):
            with self.assertRaises(ValueError):
                m.analyze(self.data)
        with self._patched(eh=({}, tuple(self.g['fdes']))):
            with self.assertRaises(ValueError):
                m.analyze(self.data)
        with self.assertRaises(ValueError):
            m.main([1])
        with self.assertRaises(ValueError):
            m.main('--out')


if __name__ == '__main__':
    unittest.main()
