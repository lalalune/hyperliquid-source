import hashlib
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import re006_tif_codec_115 as codec  # noqa: E402

PACKET = ROOT / 'research/work-items/RE-006-tif-codec-115'
DATA = codec.TARGET.read_bytes()
IMAGE = codec.Image(DATA)
STUB_FOR_ROLE = {'grow': codec.grow_stub, 'lossy': codec.lossy_stub, 'free': codec.free_stub,
                 'unknown_result': codec.unknown_ptr_stub, 'unknown_tagged': codec.unknown_fill_stub}


def file_offset(va):
    s = IMAGE.section_of(va)
    return s['offset'] + va - s['address']


def visitor(va):
    for row in codec.VISITORS:
        if row[0] == va:
            return row
    raise KeyError(va)


class TifCodec115(unittest.TestCase):
    def _setup(cls):
        cls.result = codec.build(DATA)
        cls.files = codec.render(cls.result)
        cls.stubs, cls.roles = {}, {}
        for callee, role in cls.result['callees']:
            if role not in STUB_FOR_ROLE:
                continue
            key = ('slot', int(callee[5:], 16)) if callee.startswith('slot:') else int(callee, 16)
            cls.stubs[key] = STUB_FOR_ROLE[role]
            cls.roles[key] = role
    setUpClass = classmethod(_setup)

    def mutated_image(self, va, data, expect=None):
        off = file_offset(va)
        if expect is not None:
            self.assertEqual(DATA[off:off + len(expect)], expect)
        raw = bytearray(DATA)
        raw[off:off + len(data)] = data
        return codec.Image(bytes(raw))

    def visit(self, va, text, image=IMAGE, stubs=None, pool=0x6432898):
        _, _, kind, form = visitor(va)
        got, _ = codec.run_visitor(image, va, kind, form, self.stubs if stubs is None else stubs, self.roles,
                                   text, pool)
        return got

    def test_digest(self):
        self.assertEqual(hashlib.sha256(DATA).hexdigest(), codec.SHA115)

    def test_reconstruction_matches_every_case(self):
        s = self.result['summary']
        self.assertTrue(s['reconstruction_matches_all'])
        self.assertEqual((s['serializer_matches'], s['serializer_cases']), (1260, 1260))
        self.assertEqual((s['visitor_matches'], s['visitor_cases']), (23520, 23520))
        self.assertEqual(s['visitor_inputs'], 2352)
        self.assertEqual(s['accepted_inputs'], 5)
        self.assertEqual(s['invalid_utf8_inputs'], 179)
        self.assertEqual(s['owned_copy_frees'], 895)
        self.assertEqual(s['functions'], 13)
        self.assertEqual(s['decoded_instructions'], 1720)
        self.assertEqual(sorted(k for k, v in s['callees'].items() if v == 'grow'),
                         ['0x231e050', '0x43bd910', '0x5963a10'])

    def test_every_negative_control_is_caught(self):
        self.assertTrue(self.result['summary']['all_negative_controls_caught'])
        self.assertEqual(len(self.result['negatives']), 10)
        for family, name, mismatches, cases in self.result['negatives']:
            self.assertGreater(mismatches, 0, name)
            self.assertLessEqual(mismatches, cases)

    def test_packet_files_are_byte_identical(self):
        on_disk = sorted(p.name for p in sorted(PACKET.iterdir()) if p.name not in ('README.md', 'MANIFEST.sha256'))
        self.assertEqual(on_disk, sorted(self.files))
        for name, text in self.files.items():
            self.assertEqual((PACKET / name).read_bytes(), text.encode('ascii'), name)

    def test_manifest(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        names = sorted(n for _, n in rows)
        self.assertEqual(names, sorted(p.name for p in sorted(PACKET.iterdir()) if p.name != 'MANIFEST.sha256'))
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_main_writes_reproducible_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(codec.main(['--out', tmp]), 0)
            for name, text in self.files.items():
                self.assertEqual((Path(tmp) / name).read_text(encoding='ascii'), text)

    def test_wrong_digest_rejected(self):
        raw = bytearray(DATA)
        raw[-1] ^= 1
        with self.assertRaises(codec.Reject):
            codec.build(bytes(raw))

    def test_known_visitor_outputs(self):
        for tag, name in enumerate(codec.NAMES):
            self.assertEqual(self.visit(0x25ced60, name), ('ok', tag, None, False))
            self.assertEqual(self.visit(0x25cee60, name), ('ok', 9 | tag << 8, None, False))
            self.assertEqual(self.visit(0x25ce8d0, name), ('ok', tag, None, False))
            self.assertEqual(self.visit(0x25ceb10, name), ('ok', 9 | tag << 8, None, False))
        for bad in (b'alo', b'ALO', b'Gtcx', b'Liquidation', b'FrontendMarke', b''):
            self.assertEqual(self.visit(0x25ced60, bad), ('err', None, bad, False))

    def test_bytes_visitor_reports_lossy_text_and_frees_it(self):
        bad = b'Al\xff'
        self.assertEqual(self.visit(0x25ce8d0, bad), ('err', None, b'Al\xef\xbf\xbd', True))
        self.assertEqual(self.visit(0x25ceb10, bad), ('err', None, b'Al\xef\xbf\xbd', True))
        # the str visitor reports the bytes as given and frees nothing
        self.assertEqual(self.visit(0x25ced60, bad), ('err', None, bad, False))
        # valid UTF-8 that is not a name: borrowed text, no free
        self.assertEqual(self.visit(0x25ce8d0, b'Al\xc3\xa9'), ('err', None, b'Al\xc3\xa9', False))

    def test_known_serializer_outputs(self):
        for va in codec.SERIALIZERS:
            got = codec.run_serializer(IMAGE, va, self.stubs, 4, 64, 0)
            self.assertEqual(got[0], b'\xb1LiquidationMarket')
            self.assertEqual(got[1], [])
            self.assertEqual(got[3], codec.OK_WORD)
            # empty vector: grow for the marker, then again for the 14 name bytes
            self.assertEqual(codec.run_serializer(IMAGE, va, self.stubs, 3, 0, 0)[1], [(0, 1), (1, 14)])

    def test_jump_tables_read_from_bytes(self):
        rows = self.result['jump_tables']
        self.assertEqual(len(rows), 15)
        for ser, table, tag, row_va, rel, arm, name in rows:
            got = struct.unpack('<i', IMAGE.read(int(row_va, 16), 4))[0]
            self.assertEqual(got, rel)
            self.assertEqual(int(table, 16) + rel, int(arm, 16))
            self.assertEqual(name, codec.NAMES[tag].decode())

    def test_mutated_jump_table_is_detected(self):
        rows = [r for r in self.result['jump_tables'] if r[0] == '0x25da5c0']
        row0, row2 = int(rows[0][3], 16), int(rows[2][3], 16)
        img = self.mutated_image(row0, IMAGE.read(row2, 4))
        got = codec.run_serializer(img, 0x25da5c0, self.stubs, 0, 64, 0)
        self.assertEqual(got[0], b'\xa3Gtc')
        self.assertNotEqual(got[0], codec.recon_serialize(0, 64, 0)[0])

    def test_mutated_name_byte_is_detected(self):
        # 0x25ce8ee: cmpb $0x46,(%rsi) ('F' of FrontendMarket); make it 'f'.
        img = self.mutated_image(0x25ce8f0, b'f', expect=b'F')
        self.assertEqual(self.visit(0x25ce8d0, b'FrontendMarket', image=img)[0], 'err')

    def test_mutated_sse_constant_is_detected(self):
        # 0x4566f0: 't' compared against byte 16 of LiquidationMarket by pcmpeqb.
        img = self.mutated_image(0x4566f0, b'u', expect=b't')
        self.assertEqual(self.visit(0x25ced60, b'LiquidationMarket', image=img)[0], 'err')
        self.assertEqual(self.visit(0x25ced60, b'LiquidationMarket')[0], 'ok')

    def test_mutated_reserve_bound_is_detected(self):
        # 0x25da5fc: cmp $0x2,%rcx / jbe on the Alo arm; make the bound 1.
        img = self.mutated_image(0x25da5ff, b'\x01', expect=b'\x02')
        self.assertEqual(DATA[file_offset(0x25da5fc):file_offset(0x25da5fc) + 4], bytes.fromhex('4883f902'))
        got = codec.run_serializer(img, 0x25da5c0, self.stubs, 0, 3, 0)
        self.assertNotEqual(got[1], codec.recon_serialize(0, 3, 0)[1])

    def test_unsupported_bytes_rejected(self):
        img = self.mutated_image(0x25ced60, b'\x0f\x0b')  # ud2
        with self.assertRaises(codec.Reject):
            self.visit(0x25ced60, b'Alo', image=img)

    def test_unmodelled_call_rejected(self):
        with self.assertRaises(codec.Reject):
            self.visit(0x25ced60, b'Alx', stubs={})

    def test_wrong_pool_argument_rejected(self):
        with self.assertRaises(codec.Reject):
            self.visit(0x25ced60, b'Alx', pool=0x648a608)

    def test_store_outside_scratch_rejected(self):
        m = codec.Machine(IMAGE, {})
        with self.assertRaises(codec.Reject):
            m.store(0x6432898, 0, 1)

    def test_out_of_range_address_rejected(self):
        with self.assertRaises(codec.Reject):
            IMAGE.read(0xffff_ffff_0000, 1)

    def test_variant_pools_read_from_relocations(self):
        rows = self.result['variant_tables']
        self.assertEqual(len(rows), 15)
        self.assertEqual([r[6] for r in rows], [n.decode() for n in codec.NAMES] * 3)
        for pool, index, slot, pos, va, length, text in rows:
            r_off, r_info, r_add = struct.unpack_from('<QQq', DATA, int(pos, 16))
            self.assertEqual((r_off, r_info & 0xffffffff, r_add), (int(slot, 16), 8, int(va, 16)))
            self.assertEqual(IMAGE.read(int(va, 16), length).decode(), text)

    def test_wrong_reconstructions_disagree(self):
        self.assertEqual(codec.wrong_prefix(b'Alox'), 0)
        self.assertIsNone(codec.recon_classify(b'Alox'))
        self.assertEqual(codec.wrong_casefold(b'GTC'), 2)
        self.assertNotEqual(codec.wrong_swap(b'Alo'), codec.recon_classify(b'Alo'))
        self.assertEqual(codec.wrong_first16(b'LiquidationMarkex'), 4)
        self.assertEqual(codec.wrong_first_byte(b'Axx'), 0)
        self.assertNotEqual(codec.wrong_serialize_order(1, 64, 0), codec.recon_serialize(1, 64, 0))
        self.assertNotEqual(codec.wrong_raw_error('bytes', 'result', b'\xff'),
                            codec.recon_visitor('bytes', 'result', b'\xff'))



class ExactTypeControls(unittest.TestCase):
    def test_exact_operands(self):
        class Va(int):
            pass
        class Keys(list):
            pass
        class Text(str):
            pass
        class Got(tuple):
            pass
        class Map(dict):
            pass
        class Blob(bytes):
            pass
        class Real(float):
            pass
        class Buf(bytearray):
            pass
        self.assertEqual(codec.u64(1), 1)
        self.assertEqual(codec.sx(0xFF, 8), -1)
        self.assertEqual(codec.recon_serialize(0, 64, 0)[0], b'\xa3Alo')
        self.assertEqual(codec.recon_classify(b'Alo'), 0)
        self.assertEqual(codec.lossy(b'Alo'), (b'Alo', False))
        self.assertEqual(codec.recon_visitor('str', 'result', b'Alo'), ('ok', 0, None, False))
        self.assertEqual(codec.esc(b'\x01'), '01')
        self.assertEqual(codec.tsv(('a',), [('1',)]), 'a\n1\n')
        for fn, args in ((codec.u64, (True,)),
                         (codec.u64, (Va(1),)),
                         (codec.sx, (True, 8)),
                         (codec.sx, (1, True)),
                         (codec.recon_serialize, (True, 64, 0)),
                         (codec.recon_serialize, (0, True, 0)),
                         (codec.recon_serialize, (0, 64, True)),
                         (codec.recon_classify, (Blob(b'Alo'),)),
                         (codec.lossy, (Blob(b'Alo'),)),
                         (codec.recon_visitor, (Text('str'), 'result', b'Alo')),
                         (codec.recon_visitor, ('str', Text('result'), b'Alo')),
                         (codec.recon_visitor, ('str', 'result', Blob(b'Alo'))),
                         (codec.esc, (Blob(b'\x01'),)),
                         (codec.tsv, (Got(('a',)), [('1',)])),
                         (codec.tsv, (('a',), Keys([('1',)])))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)

class SpecDomainTests(unittest.TestCase):
    def test_sx_domain(self):
        self.assertEqual(codec.sx(0xFF, 8), -1)
        for v, b in ((1, 0), (1, -1), (1, 65), (256, 8), (-1, 8), (1, 7)):
            with self.assertRaises(ValueError):
                codec.sx(v, b)
    def test_serialize_domain(self):
        self.assertEqual(codec.recon_serialize(0, 64, 0)[0], b'\xa3Alo')
        for a in ((-1, 64, 0), (5, 64, 0), (0, -1, 0), (0, 64, -1), (0, 3, 5), (0, 2**64, 0)):
            with self.assertRaises(ValueError):
                codec.recon_serialize(*a)
    def test_visitor_domain(self):
        self.assertEqual(codec.recon_visitor('str', 'result', b'Alo'), ('ok', 0, None, False))
        for a in (('bogus', 'result', b'x'), ('str', 'bogus', b'Alo')):
            with self.assertRaises(ValueError):
                codec.recon_visitor(*a)
        for bad in (5, -1, True, 1.5, 'x'):
            with self.assertRaises(ValueError):
                codec.recon_visitor('str', 'result', b'x', lambda t, v=bad: v)
        with self.assertRaises(ValueError):
            codec.recon_visitor('str', 'result', b'x', 42)
    def test_machine_domain(self):
        m = codec.Machine(IMAGE, {})
        m.store(0x10000000, 0x1234, 2)
        self.assertEqual(m.load(0x10000000, 2), 0x1234)
        for fn, a in ((m.load, (0x10000000, 0)), (m.store, (0x10000000, 256, 1)),
                      (m.store, (0x10000000, -1, 8)), (m.get, (('reg', 16), 1)),
                      (m.get, (('reg', 0), 3)), (m.setflags, (1, 3)), (m.run, (4096.5,))):
            with self.assertRaises(codec.Reject):
                fn(*a)
    def test_image_domain(self):
        with self.assertRaises(codec.Reject):
            IMAGE.read(0x1000, -1)
        with self.assertRaises(codec.Reject):
            IMAGE.relative_addends([1])
    def test_tsv_and_build_domain(self):
        self.assertEqual(codec.tsv(('a',), [('1',)]), 'a\n1\n')
        for h, r in ((('a', 'b'), ['xy']), (('a', 'b'), [('1',)]), ((1,), [('1',)]), ((), [()])):
            with self.assertRaises(ValueError):
                codec.tsv(h, r)
        with self.assertRaises(codec.Reject):
            codec.build('not bytes')
    def test_driver_domain(self):
        with self.assertRaises(ValueError):
            codec.run_serializer(IMAGE, 0x25da5c0, {}, 256, 64, 0)
        with self.assertRaises(codec.Reject):
            codec.run_visitor(IMAGE, 0x25ced60, 'bogus', 'result', {}, {}, b'x', 0)
    def test_linear_domain(self):
        with self.assertRaises(codec.Reject):
            codec.linear(IMAGE, 0x1000, 0x1000)


class DeletedFieldControls(unittest.TestCase):
    def _image(self):
        img = codec.Image.__new__(codec.Image)
        img.data = bytes(0x100)
        img.secs = [{"name": ".text", "type": 1, "flags": 6,
                     "address": 0x1000, "offset": 0, "size": 0x100}]
        img.rela = {"name": ".rela.dyn", "type": 4, "flags": 2,
                    "address": 0, "offset": 0, "size": 0}
        img.cache = {}
        return img
    def test_deleted_image_fields_refused(self):
        self.assertEqual(self._image().section_of(0x1000)["size"], 0x100)
        self.assertEqual(self._image().read(0x1000, 4), bytes(4))
        self.assertEqual(self._image().relative_addends(set()), {})
        for field, call in (("secs", lambda i: i.section_of(0x1000)),
                            ("data", lambda i: i.read(0x1000, 4)),
                            ("secs", lambda i: i.read(0x1000, 4)),
                            ("rela", lambda i: i.relative_addends(set())),
                            ("data", lambda i: i.relative_addends(set()))):
            img = self._image()
            delattr(img, field)
            with self.assertRaises(ValueError):
                call(img)


class Re006TifSurrogateRender1515Test(unittest.TestCase):
    def test_render_refuses_surrogate_text_1515(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 (or an unencodable TSV cell)
        # instead of refusing.
        exact = {'functions': [{'a': 'x'}], 'instructions': [], 'callees': [], 'jump_tables': [], 'arms': [], 'literals': [], 'variant_refs': [], 'variant_tables': [], 'serializer': [], 'visitor': [], 'paths': [], 'negatives': [], 'summary': {'a': 'x'}}
        self.assertEqual(codec.render(exact)['summary.json'],
                         '{\n  "a": "x"\n}\n')
        for bad in (dict(exact, summary={'a': '\ud800'}),
                    dict(exact, summary={'\ud800': 1}),
                    dict(exact, summary={'a': ['\udfff']}),
                    dict(exact, paths=[('\ud800',)])):
            with self.assertRaises(ValueError):
                codec.render(bad)

if __name__ == '__main__':
    unittest.main()
