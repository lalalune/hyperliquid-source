# SPDX-License-Identifier: MIT
"""Validated-identity controls for the state-root tree evidence reader.

The committed packet is the positive control: it must pass the strict
reader byte-for-byte and re-emit identically.  Every malformed spelling
below was accepted (or raised a bare non-ValueError) before the reader
was consolidated.
"""

import copy
import hashlib
import json
from pathlib import Path
import shutil
import struct
import tempfile
import unittest
from unittest import mock

from tools import abci_root_tree115 as tree

PACKET = (Path(__file__).resolve().parents[1]
          / 'research/work-items/RE-017-abci-root-tree-115')
C = dict(array_fix_base=0x90, array_fix_limit=16, array16_limit=65536,
         array16_marker=0xdc, array32_marker=0xdd, uint16_cutoff=256,
         uint32_cutoff=65536, uint_wide_shift=32, uint8_marker=0xcc,
         uint16_marker=0xcd, uint32_marker=0xce, uint64_marker=0xcf,
         buffered_nested_tag=1, pair_marker=0x92, string_marker=0xd9,
         leaf_bytes=32, formatted_length=66, hex_prefix='0x')


def sec(name='.text', typ=1, flags=6, addr=0x1000, off=0, size=0x100):
    return {'name': name, 'type': typ, 'flags': flags,
            'address': addr, 'offset': off, 'size': size}


class PacketIdentityTest(unittest.TestCase):
    def test_committed_packet_strict_and_reemits_byte_for_byte(self):
        before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                  for p in PACKET.iterdir()}
        evidence = tree.read_packet(PACKET)
        self.assertEqual(tree.check_packet(PACKET, evidence)['sha256'],
                         tree.TARGET_SHA)
        self.assertEqual((len(evidence['fdes']), len(evidence['windows']),
                          len(evidence['transfers']),
                          len(evidence['exceptions']),
                          len(evidence['witnesses'])),
                         (18, 93, 169, 40, 67))
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'packet'
            tree.emit(out, evidence)
            for name in tree._PACKET_FILES:
                self.assertEqual((out / name).read_bytes(),
                                 (PACKET / name).read_bytes(), name)
            self.assertEqual(tree.read_packet(out), evidence)
        after = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                 for p in PACKET.iterdir()}
        self.assertEqual(before, after)  # --check/read never writes

    def _tampered(self, mutate, remanifest=True):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        packet = Path(tmp.name) / 'packet'
        shutil.copytree(PACKET, packet)
        mutate(packet)
        if remanifest and (packet / 'MANIFEST.sha256').exists():
            names = sorted(p.name for p in packet.iterdir()
                           if p.name != 'MANIFEST.sha256')
            (packet / 'MANIFEST.sha256').write_text(''.join(
                f"{hashlib.sha256((packet / n).read_bytes()).hexdigest()}"
                f"  {n}\n" for n in names), encoding='utf-8')
        return packet

    def test_packet_tampering_is_rejected_by_the_reader(self):
        def summary_float(p):
            v = json.loads((p / 'summary.json').read_text(encoding='utf-8'))
            v['selected_transfers'] = 169.0
            (p / 'summary.json').write_text(json.dumps(
                v, indent=2, sort_keys=True) + '\n', encoding='utf-8')

        def summary_drift(p):
            v = json.loads((p / 'summary.json').read_text(encoding='utf-8'))
            v['selected_transfers'] = 168
            (p / 'summary.json').write_text(json.dumps(
                v, indent=2, sort_keys=True) + '\n', encoding='utf-8')

        def duplicate_key(p):
            text = (p / 'summary.json').read_text(encoding='utf-8')
            (p / 'summary.json').write_text(
                text.replace('"target_release": "115"',
                             '"target_release": "115", '
                             '"target_release": "115"'), encoding='utf-8')

        def nan_value(p):
            text = (p / 'summary.json').read_text(encoding='utf-8')
            (p / 'summary.json').write_text(
                text.replace('"selected_transfers": 169',
                             '"selected_transfers": NaN'), encoding='utf-8')

        def trailing_blank(p):
            with (p / 'windows.tsv').open('a') as handle:
                handle.write('\n')

        def renamed_window(p):
            text = (p / 'windows.tsv').read_text(encoding='utf-8')
            (p / 'windows.tsv').write_text(
                text.replace('context_root_mode', 'context_root_modex', 1), encoding='utf-8')

        def constants_drift(p):
            v = json.loads((p / 'constants.json').read_text(encoding='utf-8'))
            v['derived']['pair_marker'] = 0x93
            (p / 'constants.json').write_text(json.dumps(
                v, indent=2, sort_keys=True) + '\n', encoding='utf-8')

        def body_drift(p):
            v = json.loads((p / 'functions.json').read_text(encoding='utf-8'))
            v[0]['body_hex'] = '00' + v[0]['body_hex'][2:]
            (p / 'functions.json').write_text(json.dumps(
                v, indent=2, sort_keys=True) + '\n', encoding='utf-8')

        def witness_drift(p):
            lines = (p / 'unwind-witnesses.tsv').read_text(encoding='utf-8').splitlines()
            cells = lines[1].split('\t')
            cells[3] = 'covered' if cells[3] != 'covered' else 'no_lsda'
            lines[1] = '\t'.join(cells)
            (p / 'unwind-witnesses.tsv').write_text('\n'.join(lines) + '\n', encoding='utf-8')

        for mutate in (summary_float, summary_drift, duplicate_key,
                       nan_value, trailing_blank, renamed_window,
                       constants_drift, body_drift, witness_drift):
            with self.subTest(mutate=mutate.__name__), \
                    self.assertRaises(ValueError):
                tree.read_packet(self._tampered(mutate))
        # Manifest drift, extra file and a lone README are refused too.
        with self.assertRaises(ValueError):
            tree.read_packet(self._tampered(
                lambda p: (p / 'README.md').write_text('tampered\n', encoding='utf-8'),
                remanifest=False))
        with self.assertRaises(ValueError):
            tree.read_packet(self._tampered(
                lambda p: (p / 'extra.txt').write_text('x\n', encoding='utf-8'),
                remanifest=False))
        with self.assertRaises(ValueError):
            tree.read_packet(self._tampered(
                lambda p: (p / 'MANIFEST.sha256').unlink(),
                remanifest=False))
        with self.assertRaises(ValueError):
            tree.read_packet(str(PACKET))


class SectionAndImageIdentityTest(unittest.TestCase):
    def test_section_rows_and_mapping_do_not_alias(self):
        data = bytes(range(256)) * 2
        self.assertEqual(tree.read_va(data, [sec()], 0x1004, 4), data[4:8])
        bad_rows = [
            [sec(size=1 << 70, addr=0)], [sec(addr=1 << 70)],
            [sec(off=-1)], [sec(flags=True)], [sec(size=256.0)],
            [sec(name=5)], [dict(sec(), extra=1)],
            [{k: v for k, v in sec().items() if k != 'flags'}],
            'not-rows', [],
        ]
        for rows in bad_rows:
            with self.subTest(rows=repr(rows)[:60]), \
                    self.assertRaises(ValueError):
                tree.one_section(rows, '.text')
        with self.assertRaises(ValueError):  # va + size wraps u64
            tree.mapping([sec(addr=(1 << 64) - 8, size=64)],
                         (1 << 64) - 4, 8)
        for va, size in ((True, 4), (0x1000, 4.0), (0x1000, 0),
                         (-1, 4), (0x1000, True)):
            with self.subTest(va=va, size=size), self.assertRaises(ValueError):
                tree.mapping([sec()], va, size)
        # Corruption controls read a mutable bytearray copy of the image.
        self.assertEqual(tree.read_va(bytearray(data), [sec()], 0x1000, 4), data[:4])
        for bad in (memoryview(data), 'text'):
            with self.subTest(data=type(bad)), self.assertRaises(ValueError):
                tree.read_va(bad, [sec()], 0x1000, 4)
        with self.assertRaises(ValueError):
            tree.exact(data, [sec()], 0x1000, b'')
        with self.assertRaises(ValueError):
            tree.exact(data, [sec()], 0x1000, bytearray(data[:4]))

    def test_digest_operands_are_exact(self):
        digest = hashlib.sha256(b'x').hexdigest()
        self.assertEqual(tree.authenticate(b'x', digest), digest)
        for bad in ('zz', digest.upper(), digest[:-1], 5, None):
            with self.subTest(expected=bad), self.assertRaises(ValueError):
                tree.authenticate(b'x', bad)
        with self.assertRaises(ValueError):
            tree.authenticate(memoryview(b'x'), digest)
        body = bytes(0x100)
        self.assertEqual(
            tree.validate_body(body, [sec()], 0x1000, 0x1004,
                               hashlib.sha256(body[:4]).hexdigest())[0], 0)
        with self.assertRaises(ValueError):
            tree.validate_body(body, [sec()], 0x1000, 0x1004, 'zz')


class RelocationAndTransferIdentityTest(unittest.TestCase):
    def test_relocation_and_dynamic_binding_types(self):
        blob = struct.pack('<QQq', 0x2000, 8, 0x1000) + bytes(64)
        secs = [sec('.rela.dyn', 4, 2, 0x2000, 0, 24)]
        self.assertEqual(tree.find_relocation(blob, secs, 0x2000)
                         ['addend_va'], '0x1000')
        with self.assertRaises(ValueError):  # not SHT_RELA
            tree.find_relocation(blob, [sec('.rela.dyn', 1, 2, 0x2000, 0, 24)],
                                 0x2000)
        for slot in (True, 8192.0, '0x2000', -1, 1 << 64):
            with self.subTest(slot=slot), self.assertRaises(ValueError):
                tree.find_relocation(blob, secs, slot)
        # Synthetic GLOB_DAT binding for memmove.
        rela = struct.pack('<QQq', 0x3000, (1 << 32) | 6, 0)
        sym = bytes(24) + struct.pack('<IBBHQQ', 1, 0x12, 0, 0, 0, 0)
        strings = b'\0memmove\0'
        image = rela + sym + strings + bytes(64)
        dyn_secs = [sec('.rela.dyn', 4, 2, 0x2000, 0, 24),
                    sec('.dynsym', 11, 2, 0x2100, 24, 48),
                    sec('.dynstr', 3, 2, 0x2200, 72, len(strings))]
        row = tree.dynamic_binding(image, dyn_secs, 0x3000, 'memmove')
        self.assertEqual((row['symbol'], row['symbol_index']), ('memmove', 1))
        with self.assertRaises(ValueError):  # wrong dynsym type
            tree.dynamic_binding(
                image, [dyn_secs[0], sec('.dynsym', 1, 2, 0x2100, 24, 48),
                        dyn_secs[2]], 0x3000, 'memmove')
        with self.assertRaises(ValueError):
            tree.dynamic_binding(image, dyn_secs, 0x3000, 'memmove\0')

    def test_transfer_decoding(self):
        cases = [(bytes.fromhex('e801000000'), ('call', 0x1006)),
                 (bytes.fromhex('ebfe'), ('jump', 0x1000)),
                 (bytes.fromhex('0f8501000000'), ('conditional', 0x1007)),
                 (bytes.fromhex('ff1501000000'), ('rip_slot', 0x1007))]
        for raw, expected in cases:
            data = raw + bytes(0x100)
            self.assertEqual(tree.decode_transfer(data, [sec()], 0x1000)[:2],
                             expected)
        data = b'\xe8' + struct.pack('<i', -0x2000) + bytes(0x100)
        with self.assertRaises(ValueError):  # wrapping target
            tree.decode_transfer(data, [sec()], 0x1000)
        for va in (True, 4096.0, '0x1000'):
            with self.subTest(va=va), self.assertRaises(ValueError):
                tree.decode_transfer(bytes(0x100), [sec()], va)
        with self.assertRaises(ValueError):
            tree.validate_transfer(bytes.fromhex('e801000000') + bytes(0x100),
                                   [sec()], 0x1000, 4102.0)


class TableAndLsdaIdentityTest(unittest.TestCase):
    def test_selected_tables_validated_whole(self):
        tree._validate_tables()
        data = bytes(0x100)
        digest = hashlib.sha256(bytes(4)).hexdigest()
        with mock.patch.object(tree, 'WINDOWS',
                               (('w', 'context', 0x1000, 0x1004),
                                ('w', 'context', 0x1000, 0x1004))), \
                mock.patch.object(tree, 'CONTEXT_HASHES', {'w': digest}):
            with self.assertRaises(ValueError):  # duplicate window label
                tree.selected_windows(data, [sec()], [])
        with mock.patch.object(tree, 'WINDOWS',
                               (('w', 'context', 0x1000, 0x1004),)), \
                mock.patch.object(tree, 'CONTEXT_HASHES', {}):
            with self.assertRaises(ValueError):  # context hash missing
                tree.selected_windows(data, [sec()], [])
        with mock.patch.object(tree, 'TRANSFERS',
                               (('t', 0x1000, 0x1006), ('t', 0x1008, 0x1006))):
            with self.assertRaises(ValueError):  # duplicate transfer label
                tree.selected_transfers(data, [sec()], [])
        fdes = [{'role': 'x', 'start': 0x1000, 'end': 0x1100},
                {'role': 'y', 'start': 0x1000, 'end': 0x1200}]
        with self.assertRaises(ValueError):  # duplicate FDE start
            tree.selected_windows(data, [sec()], fdes)

    def test_selected_fdes_helper_results_validated(self):
        secs = [sec()]
        with mock.patch.object(tree, 'unwind_index',
                               return_value=(secs, [{'start': True,
                                                     'fde': 0x2000}])):
            with self.assertRaises(ValueError):
                tree.selected_fdes(bytes(0x100), secs)
        dup = [{'start': 0x1000, 'end': 0x1100, 'fde': 1, 'cie': 2,
                'lsda': None}] * 2
        with mock.patch.object(tree, 'unwind_index',
                               return_value=(secs, [])), \
                mock.patch.object(tree, 'eh_frame_records',
                                  return_value=([], dup)):
            with self.assertRaises(ValueError):
                tree.selected_fdes(bytes(0x100), secs)
        with self.assertRaises(ValueError):
            tree.selected_fdes(memoryview(bytes(0x100)), secs)

    def test_lsda_sites_do_not_alias(self):
        fde = {'role': 'x', 'start': 0x1000, 'end': 0x1100, 'lsda': 0x1000}
        secs = [sec('.gcc_except_table', 1, 2, 0x1000, 0, 0x100)]

        def image(body):
            return b'\xff\xff\x01' + bytes([len(body)]) + body + bytes(0x100)

        rows = tree.lsda_call_sites(image(bytes([0, 4, 8, 1, 4, 4, 0, 0])),
                                    secs, fde)
        self.assertEqual([(r['start_va'], r['landing_va'], r['action'])
                          for r in rows],
                         [(0x1000, 0x1008, 1), (0x1004, None, 0)])
        bad = [bytes([0, 4, 0, 0, 0, 4, 0, 0]),        # duplicate site
               bytes([4, 4, 0, 0, 0, 4, 0, 0]),        # overlapping site
               bytes([0, 0, 0, 0]),                    # zero length
               bytes([0, 4, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                      0xff, 0xff, 0xff, 0x7f])]        # action above u64
        for body in bad:
            with self.subTest(body=body.hex()), self.assertRaises(ValueError):
                tree.lsda_call_sites(image(body), secs, fde)
        with self.assertRaises(ValueError):  # bool LSDA address
            tree.lsda_call_sites(image(bytes([0, 4, 0, 0])), secs,
                                 dict(fde, lsda=True))
        with self.assertRaises(ValueError):  # wrong section type
            tree.lsda_call_sites(image(bytes([0, 4, 0, 0])),
                                 [sec('.gcc_except_table', 3, 2, 0x1000, 0,
                                      0x100)], fde)
        self.assertEqual(tree.lsda_call_sites(b'', secs,
                                              dict(fde, lsda=None)), [])


class ModelIdentityTest(unittest.TestCase):
    def test_model_positive_controls(self):
        self.assertEqual(tree.array_header(15, C).hex(), '9f')
        self.assertEqual(tree.array_header(16, C).hex(), 'dc0010')
        self.assertEqual(tree.unsigned(127, C).hex(), '7f')
        self.assertEqual(tree.unsigned(128, C).hex(), 'cc80')
        self.assertEqual(tree.unsigned(1 << 32, C).hex(),
                         'cf0000000100000000')
        self.assertEqual(tree.tree_preimage([], C), b'\x90')
        self.assertEqual(tree.tree_preimage([(0, bytes(32))], C),
                         b'\x91\x92\x00\xd9\x42' + b'0x' + b'00' * 32)
        self.assertEqual(tree.child_kind(1, True, C), 'nested')
        self.assertEqual(tree.child_kind(2, True, C), 'leaf')

    def test_model_marker_aliasing_refused(self):
        cases = [
            lambda: tree.array_header(2, dict(C, array_fix_limit=3,
                                              array_fix_base=0)),
            lambda: tree.array_header(16, dict(C, array16_marker=0x90)),
            lambda: tree.array_header(16, dict(C, array32_marker=0xdc)),
            lambda: tree.unsigned(200, dict(C, uint8_marker=5)),
            lambda: tree.unsigned(300, dict(C, uint16_marker=0xcc)),
            lambda: tree.unsigned(300, dict(C, uint16_cutoff=1024)),
            lambda: tree.unsigned(70000, dict(C, uint32_cutoff=1 << 20)),
            lambda: tree.unsigned(1, dict(C, uint_wide_shift=1 << 20)),
            lambda: tree.tree_preimage([(0, bytes(32))],
                                       dict(C, string_marker=0x92)),
            lambda: tree.tree_preimage([(0, bytes(32))],
                                       dict(C, formatted_length=65)),
            lambda: tree.tree_preimage([(0, bytes(32))], C,
                                       active={'junk'}),
            lambda: tree.child_kind(1, 1, C),
        ]
        for case in cases:
            with self.assertRaises(ValueError):
                case()
        deep, cursor = [], None
        cursor = deep
        for _ in range(600):
            nxt = []
            cursor.append((0, nxt))
            cursor = nxt
        with self.assertRaises(ValueError):  # not a bare RecursionError
            tree.tree_preimage(deep, C)

    def test_constants_validated_whole(self):
        evidence = tree.read_packet(PACKET)
        constants = evidence['constants']
        self.assertIs(tree._validate_constants(constants), constants)
        for bad in (dict(constants, extra=1),
                    {k: v for k, v in constants.items() if k != 'sentinel'},
                    dict(constants, pair_marker=0x93),
                    dict(constants, hex_prefix='0X'),
                    dict(constants, sentinel=True),
                    dict(constants, formatted_length=65)):
            with self.assertRaises(ValueError):
                tree._validate_constants(bad)


class RenderAndEmitIdentityTest(unittest.TestCase):
    def test_render_fdes_identity(self):
        evidence = tree.read_packet(PACKET)
        rendered = tree.render_fdes(evidence['fdes'])
        self.assertEqual([r['role'] for r in rendered],
                         [f['role'] for f in evidence['fdes']])
        fde = dict(evidence['fdes'][0])
        for bad in (dict(fde, body_sha256='zz'),
                    dict(fde, body_hex='nothex!'),
                    dict(fde, body_hex=fde['body_hex'][:-2]),
                    dict(fde, fde=1 << 70),
                    dict(fde, lsda=True)):
            with self.assertRaises(ValueError):
                tree.render_fdes([bad])
        with self.assertRaises(ValueError):  # duplicate start / overlap
            tree.render_fdes([fde, dict(fde, role='other')])

    def test_tsv_and_json_renderers(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tree.write_tsv(root / 'x.tsv', ['a', 'b'], [(1, 'x')])
            self.assertEqual((root / 'x.tsv').read_text(encoding='utf-8'), 'a\tb\n1\tx\n')
            tree.write_json(root / 'x.json', {'a': [1, True, None]})
            for call in (
                    lambda: tree.write_tsv(str(root / 'y.tsv'), ['a'], [(1,)]),
                    lambda: tree.write_json(str(root / 'y.json'), {}),
                    lambda: tree.write_tsv(root / 'y.tsv', ['a', 'a'],
                                           [(1, 2)]),
                    lambda: tree.write_tsv(root / 'y.tsv', ['a'],
                                           [('x\ty',)]),
                    lambda: tree.write_tsv(root / 'y.tsv', ['a'],
                                           [('x\ny',)]),
                    lambda: tree.write_tsv(root / 'y.tsv', ['a'], [(-1,)]),
                    lambda: tree.write_json(root / 'y.json', {'a': 1.5}),
                    lambda: tree.write_json(root / 'y.json', {'a': (1,)}),
                    lambda: tree.write_json(root / 'y.json', {1: 'a'}),
                    lambda: tree.write_json(root / 'y.json', {'a': '\ud800'}),
            ):
                with self.assertRaises(ValueError):
                    call()
            cyclic = []
            cyclic.append(cyclic)
            with self.assertRaises(ValueError):  # not RecursionError
                tree.write_json(root / 'y.json', cyclic)

    def test_emit_validates_before_writing(self):
        evidence = tree.read_packet(PACKET)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mutations = []
            bad = copy.deepcopy(evidence)
            bad['transfers'][0]['va'] = True
            mutations.append(bad)
            bad = copy.deepcopy(evidence)
            bad['sha256'] = 123
            mutations.append(bad)
            bad = copy.deepcopy(evidence)
            bad['windows'][0]['bytes_hex'] = '00' + bad['windows'][0][
                'bytes_hex'][2:]
            mutations.append(bad)
            bad = copy.deepcopy(evidence)
            bad['witnesses'][0]['coverage'] = 'covered'
            mutations.append(bad)
            bad = copy.deepcopy(evidence)
            bad['exceptions'].append(dict(bad['exceptions'][0]))
            mutations.append(bad)
            bad = copy.deepcopy(evidence)
            bad['location']['line'] = 124
            mutations.append(bad)
            bad = copy.deepcopy(evidence)
            bad['boundaries']['digest']['addend_va'] = '0x41c5141'
            mutations.append(bad)
            bad = copy.deepcopy(evidence)
            bad['move_binding']['symbol'] = 'memcpy'
            mutations.append(bad)
            bad = copy.deepcopy(evidence)
            bad['constants'] = dict(bad['constants'], extra=1)
            mutations.append(bad)
            mutations.append({})
            for index, bad in enumerate(mutations):
                out = root / f'out{index}'
                with self.subTest(index=index), \
                        self.assertRaises(ValueError):
                    tree.emit(out, bad)
                self.assertFalse(out.exists())  # no partial packet
            with self.assertRaises(ValueError):
                tree.emit(str(root / 'out'), evidence)
            # A malformed re-emit leaves an existing packet untouched.
            out = root / 'packet'
            tree.emit(out, evidence)
            before = {p.name: p.read_bytes() for p in out.iterdir()}
            with self.assertRaises(ValueError):
                tree.emit(out, mutations[0])
            self.assertEqual({p.name: p.read_bytes() for p in out.iterdir()},
                             before)

    def test_main_argument_identity(self):
        with self.assertRaises(ValueError):
            tree.main('--out')
        with self.assertRaises(SystemExit):  # --out/--check is required
            tree.main([])


if __name__ == '__main__':
    unittest.main()
