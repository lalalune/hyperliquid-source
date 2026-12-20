import copy
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import wire_qty_normal_form as w
from wire_qty_normal_form import (
    HIGH, _rela_records, _validated_params, divisible_ten, generate,
    limb_relation,
    normal_form, parameters, read, reciprocal,
)
from elf_index import sections

PARAMS = {
    'high': [
        {'multiplier': 3435973837, 'shift': 35, 'divisor': 10, 'preshift': 0},
        {'multiplier': 1374389535, 'shift': 37, 'divisor': 100, 'preshift': 0},
        {'multiplier': 274877907, 'shift': 38, 'divisor': 1000, 'preshift': 0},
        {'multiplier': 3518437209, 'shift': 45, 'divisor': 10000, 'preshift': 0},
        {'multiplier': 175921861, 'shift': 39, 'divisor': 100000, 'preshift': 5},
        {'multiplier': 1125899907, 'shift': 50, 'divisor': 1000000, 'preshift': 0},
        {'multiplier': 1801439851, 'shift': 54, 'divisor': 10000000, 'preshift': 0},
        {'multiplier': 1441151881, 'shift': 57, 'divisor': 100000000, 'preshift': 0},
    ],
    'low_multiplier': 1844674407370955162,
    'inverse_five': 14757395258967641293,
    'divisibility_bound': 1844674407370955161,
}


def build(section_rows):
    names = b'\0'
    offsets = []
    for name, *_ in section_rows:
        offsets.append(len(names))
        names += name.encode() + b'\0'
    shstr_name = len(names)
    names += b'.shstrtab\0'
    blob = bytearray(64)
    rows = [(0, 0, 0, 0, 0, 0)]
    for (name, typ, flags, addr, content), name_off in zip(section_rows, offsets):
        offset = len(blob)
        if typ != 8:
            blob += content
        rows.append((name_off, typ, flags, addr, offset, len(content)))
    shstr_offset = len(blob)
    blob += names
    rows.append((shstr_name, 3, 0, 0, shstr_offset, len(names)))
    shoff = len(blob)
    for name_off, typ, flags, addr, offset, size in rows:
        blob += struct.pack('<IIQQQQIIQQ', name_off, typ, flags, addr,
                            offset, size, 0, 0, 8, 0)
    blob[:64] = struct.pack(
        '<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01' + bytes(10), 2, 62, 1,
        0x1000, 0, shoff, 0, 64, 0, 0, 64, len(rows), len(rows) - 1)
    return bytes(blob)


def rela(entries, tail=b''):
    return b''.join(struct.pack('<QQq', slot, (sym << 32) | typ, add)
                    for slot, typ, add, *rest in entries
                    for sym in [rest[0] if rest else 0]) + tail


def image(*, rela_rows=None, extra=(), text=None):
    rows = [('.text', 1, 6, 0x1000, text if text is not None else bytes(0x100)),
            ('.bss', 8, 3, 0x2000, bytes(0x40)),
            ('.debug', 1, 0, 0x3000, b'DEBUG!' + bytes(0x3a))]
    rows += list(rela_rows if rela_rows is not None else
                 [('.rela.dyn', 4, 2, 0x4000,
                   rela([(0x5000, 8, 0x1000), (0x5008, 6, 0, 3)]))])
    rows += list(extra)
    return build(rows)


def parameter_image(mutate=None):
    base = 0x41c5000
    body = bytearray(0xc00)
    for (site, offset, shift_site, _d, pre), row in zip(HIGH, PARAMS['high']):
        prefix = b'\x41\xb8' if offset == 2 else (
            b'\x4d\x69\xc7' if pre else b'\x4d\x69\xc1')
        body[site - base:site - base + offset] = prefix
        struct.pack_into('<I', body, site + offset - base, row['multiplier'])
        body[shift_site - base:shift_site - base + 4] = (
            b'\x49\xc1\xe8' + bytes([row['shift']]))
    body[0x41c59a5 - base:0x41c59a9 - base] = b'\x41\xc1\xef\x05'
    for site, prefix, value in (
            (0x41c584f, b'\x49\xba', PARAMS['low_multiplier']),
            (0x41c585f, b'\x49\xbb', PARAMS['inverse_five']),
            (0x41c5870, b'\x49\xbe', PARAMS['divisibility_bound'])):
        body[site - base:site - base + 2] = prefix
        struct.pack_into('<Q', body, site + 2 - base, value)
    if mutate is not None:
        body[mutate - base] ^= 0xff
    return build([('.text', 1, 6, base, bytes(body))])


class WireQtyIdentityTest(unittest.TestCase):
    def test_positive_synthetic_and_scalar_identity(self):
        data = image()
        self.assertEqual(read(data, 0x1000, 4)[1], bytes(4))
        records = _rela_records(sections(data), data)
        self.assertEqual(records[0x5000], (8, 0x1000))
        self.assertEqual(records[0x5008], ((3 << 32) | 6, 0))
        self.assertEqual(parameters(parameter_image()), PARAMS)
        for n in (0, 1, 10, 100000000, 1234500000, (1 << 63) - 1,
                  9999999900000000):
            self.assertEqual(limb_relation(n, copy.deepcopy(PARAMS)),
                             normal_form(n), n)
        cert = reciprocal(PARAMS['high'][0]['multiplier'], 35, 10, w.HMAX)
        self.assertTrue(cert['complete_integer_domain'])
        for x in (0, 10, 20, 10 * (1 << 32) - 10):
            self.assertTrue(divisible_ten(
                x, PARAMS['inverse_five'], PARAMS['divisibility_bound']))
        for x in (1, 9, 11, 10 * (1 << 32) - 1):
            self.assertFalse(divisible_ten(
                x, PARAMS['inverse_five'], PARAMS['divisibility_bound']))

    def test_read_refuses_unallocated_and_inexact_spellings(self):
        data = image()
        for va, n in ((0x2000, 4),      # SHT_NOBITS .bss
                      (0x3000, 6),      # non-allocated .debug
                      (True, 1), (0x1000, 0), (0x1000, -1),
                      (0x1000, 1.0), (0x1000, True), (-1, 1)):
            with self.assertRaises(ValueError, msg=(va, n)):
                read(data, va, n)
        overlap = image(extra=[('.text2', 1, 6, 0x1000, bytes(0x100))])
        with self.assertRaises(ValueError):
            read(overlap, 0x1000, 4)

    def test_rela_reader_refuses_ambiguous_or_malformed_sections(self):
        good = ('.rela.dyn', 4, 2, 0x4000, rela([(0x5000, 8, 0x1000)]))
        variants = [
            [],  # missing: StopIteration before
            [good, ('.rela.dyn', 4, 2, 0x4100, rela([(0x5000, 8, 0x1010)]))],
            [('.rela.dyn', 1, 2, 0x4000, rela([(0x5000, 8, 0x1000)]))],
            [('.rela.dyn', 4, 0, 0x4000, rela([(0x5000, 8, 0x1000)]))],
            [('.rela.dyn', 4, 2, 0x4000,
              rela([(0x5000, 8, 0x1000)], tail=b'x'))],
            [('.rela.dyn', 4, 2, 0x4000,
              rela([(0x5000, 8, 0x1000), (0x5000, 8, 0x1010)]))],
            [('.rela.dyn', 4, 2, 0x4001, rela([(0x5001, 8, 0x1000)]))],
            [('.rela.dyn', 4, 2, 0x4000, rela([(0x5000, 8, -1)]))],
            [('.rela.dyn', 4, 2, 0x4000, rela([(0x5000, 8, 0x1000, 7)]))],
        ]
        for rows in variants:
            data = image(rela_rows=rows)
            with self.assertRaises(ValueError, msg=rows):
                _rela_records(sections(data), data)

    def test_scalar_proofs_refuse_inexact_domains(self):
        for args in ((True, 0, 1, 0), (1.5, 1, 3, 10), (10, 4.0, 10, 100),
                     (10, -1, 10, 100), (10, 4, 0, 10), (10, 4, -10, 100),
                     (10, 4, 10, -1), (10, 999, 10, 100), (0, 4, 10, 100)):
            with self.assertRaises(ValueError, msg=args):
                reciprocal(*args)
        for args in ((True, 1, 10), (-10, PARAMS['inverse_five'], 10),
                     (10 + (1 << 64), PARAMS['inverse_five'],
                      PARAMS['divisibility_bound']),
                     (10, 1.0, 10), (10, PARAMS['inverse_five'], True)):
            with self.assertRaises(ValueError, msg=args):
                divisible_ten(*args)

    def test_parameter_table_is_validated_whole(self):
        def mutated(fn):
            params = copy.deepcopy(PARAMS)
            fn(params)
            return params
        variants = [
            [], None, {},
            mutated(lambda p: p.update(high=p['high'][:7])),
            mutated(lambda p: p['high'].append(dict(p['high'][-1]))),
            mutated(lambda p: p['high'][0].update(multiplier=True)),
            mutated(lambda p: p['high'][0].update(shift=-1)),
            mutated(lambda p: p['high'][0].update(shift=64)),
            mutated(lambda p: p['high'][4].update(preshift=999)),
            mutated(lambda p: p['high'][0].update(divisor=999)),
            mutated(lambda p: p.pop('low_multiplier')),
            mutated(lambda p: p.update(extra=1)),
            mutated(lambda p: p['high'][0].update(extra=1)),
        ]
        for params in variants:
            with self.assertRaises(ValueError, msg=repr(params)[:80]):
                limb_relation(1000000000, params)
            with self.assertRaises(ValueError, msg=repr(params)[:80]):
                limb_relation(0, params)

    def test_counterfactual_tables_compute_but_do_not_certify(self):
        # limb_relation is the semantic witness for mutated operands
        # (tools/wire_qty_rust.py target_controls): a table whose
        # certificates no longer hold must still compute a different
        # relation, while the attesting reader refuses it.
        for fn in (lambda p: p['high'][0].update(multiplier=1),
                   lambda p: p.update(inverse_five=0xce),
                   lambda p: p.update(divisibility_bound=10),
                   lambda p: p.update(low_multiplier=1)):
            params = copy.deepcopy(PARAMS)
            fn(params)
            limb_relation(1000000000, params)  # computes, does not attest
            with self.assertRaises(ValueError):
                _validated_params(params, certificates=True)
        self.assertEqual(
            _validated_params(copy.deepcopy(PARAMS), certificates=True),
            PARAMS)

    def test_parameter_immediates_need_their_instructions(self):
        for site in (HIGH[0][0], HIGH[1][0], HIGH[0][2], 0x41c59a5,
                     0x41c584f, 0x41c585f, 0x41c5870):
            with self.assertRaises(ValueError, msg=hex(site)):
                parameters(parameter_image(mutate=site))

    def test_generate_refuses_inexact_paths(self):
        with self.assertRaises(ValueError):
            generate('/bin/ls', Path('/tmp/out'))
        with self.assertRaises(ValueError):
            generate(Path('/bin/ls'), '/tmp/out')

    def test_real_binary_controls(self):
        for path in ('/bin/ls', '/usr/bin/python3.12'):
            if not Path(path).exists():
                continue
            data = Path(path).read_bytes()
            secs = sections(data)
            text = next(s for s in secs if s['name'] == '.text')
            self.assertEqual(len(read(data, text['address'], 16)[1]), 16)
            records = _rela_records(secs, data)
            rela_sec = next(s for s in secs if s['name'] == '.rela.dyn')
            self.assertEqual(len(records), rela_sec['size'] // 24)
            self.assertGreater(len(records), 0)


if __name__ == '__main__':
    unittest.main()
