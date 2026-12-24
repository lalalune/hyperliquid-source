import hashlib
import importlib.util
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('dex_kind_state_codec_115', ROOT / 'tools/dex_kind_state_codec_115.py')
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

PACKET = ROOT / 'research/work-items/dex-registry-main-hip3-state-codec-115'


def patched(data, va, raw):
    image = tool.Image(data)
    s = image.section_of(va)
    off = s['offset'] + va - s['address']
    out = bytearray(data)
    out[off:off + len(raw)] = raw
    return bytes(out)


class DexKindStateCodecTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = tool.TARGET.read_bytes()
        cls.result = tool.build(cls.data)
        cls.files = tool.render(cls.result)

    def test_capture_identity(self):
        self.assertEqual(hashlib.sha256(self.data).hexdigest(), tool.SHA115)

    def test_reconstruction_matches_every_case(self):
        s = self.result['summary']
        self.assertTrue(s['reconstruction_matches_all'])
        self.assertEqual(s['serializer_matches'], s['serializer_cases'])
        self.assertEqual(s['visitor_matches'], s['visitor_cases'])
        self.assertGreater(s['serializer_cases'], 5000)
        self.assertGreater(s['visitor_cases'], 6000)
        self.assertGreater(s['failure_cases'], 600)
        verdicts = {r[-1] for r in self.result['serializer'] + self.result['failures'] + self.result['visitor']}
        self.assertEqual(verdicts, {'match'})

    def test_every_negative_control_is_caught(self):
        self.assertTrue(self.result['summary']['all_negative_controls_caught'])
        for family, name, mismatches, cases in self.result['negatives']:
            self.assertGreater(mismatches, 0, '%s/%s not caught' % (family, name))
            self.assertLess(mismatches, cases + 1)

    def test_packet_files_are_reproduced_byte_for_byte(self):
        on_disk = sorted(p.name for p in PACKET.iterdir() if p.name not in ('README.md', 'MANIFEST.sha256'))
        self.assertEqual(on_disk, sorted(self.files))
        for name, text in self.files.items():
            self.assertEqual((PACKET / name).read_bytes(), text.encode('ascii'), name)

    def test_manifest_covers_packet(self):
        rows = [l.split('  ', 1) for l in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        names = sorted(n for _, n in rows)
        self.assertEqual(names, sorted(p.name for p in PACKET.iterdir() if p.name != 'MANIFEST.sha256'))
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_variant_pools_decode_to_names(self):
        texts = [(r[0], r[6]) for r in self.result['variant_tables']]
        for pool in tool.VARIANT_POOLS:
            self.assertEqual([t for p, t in texts if p == '0x%x' % pool], ['Main', 'Hip3'])

    def test_reconstruction_examples(self):
        copy = tool.SERIALIZERS[0]
        main = {0: tool.NICHE_MAIN, 0x30: 0, 0x78: 0, 0x90: tool.NONE_90}
        data, log, end, result = tool.recon_serialize(copy, 0, main, 64, 0, None)
        self.assertEqual(data, b'\x81\xa4Main\x94')
        self.assertEqual(result[0], tool.OK_WORD)
        hip3 = {0: 0, 0x30: 0, 0x78: 1, 0x90: tool.NONE_90}
        data, log, end, result = tool.recon_serialize(copy, 1, hip3, 64, 0, None)
        self.assertIn(('map_header', 4), log)
        self.assertEqual(data, b'\x81\xa4Hip3\xa6limits\xa6schema\xa5state')
        self.assertEqual(tool.recon_visitor(b'Hip3'), ('ok', 0x109))
        self.assertEqual(tool.recon_visitor(b'hip3'), ('err', None))

    def test_rejects_other_capture(self):
        with self.assertRaises(tool.Reject):
            tool.build(self.data[:-1] + bytes([self.data[-1] ^ 1]))

    def test_rejects_unmapped_address(self):
        image = tool.Image(self.data)
        with self.assertRaises(tool.Reject):
            image.read(0x10, 4)

    def _visitor(self, data, text):
        image = tool.Image(data)
        stubs = {0x17fbba0: tool.error_stub}
        return tool.run_visitor(image, 0x2b94d80, stubs, text, 0x644cbb0)[0]

    def test_visitor_name_mutation_is_detected(self):
        self.assertEqual(self._visitor(self.data, b'Hip3'), ('ok', 0x109))
        # cmpl $imm32,(%rsi) at 0x2b94d8e: immediate starts 2 bytes in
        bad = patched(self.data, 0x2b94d90, b'Hip4')
        self.assertEqual(self._visitor(bad, b'Hip3'), ('err', None))
        self.assertNotEqual(self._visitor(bad, b'Hip3'), tool.recon_visitor(b'Hip3'))

    def _serialize(self, data, flag, value, cap):
        image = tool.Image(data)
        copy = tool.SERIALIZERS[0]
        stubs = tool.make_stubs(image, copy, tool.Script(copy, None), 0x231e050)
        return tool.run_serializer(image, copy, stubs, flag, value, cap, 0)[:4]

    def test_serializer_byte_mutations_are_detected(self):
        main = {0: tool.NICHE_MAIN, 0x30: 0, 0x78: 0, 0x90: tool.NONE_90}
        want = tool.recon_serialize(tool.SERIALIZERS[0], 0, main, 6, 0, None)
        self.assertEqual(self._serialize(self.data, 0, main, 6), want)
        # or $0x84,%bpl at 0x2bc2791 (41 80 cd 84): header byte immediate
        self.assertEqual(self.data[self._off(0x2bc2791):self._off(0x2bc2791) + 4], bytes.fromhex('4080cd84'))
        bad = patched(self.data, 0x2bc2794, b'\x80')
        self.assertNotEqual(self._serialize(bad, 0, main, 6), want)
        # cmp $0x3,%rax at 0x2bc276b (48 83 f8 03): reserve bound of the name
        self.assertEqual(self.data[self._off(0x2bc276b):self._off(0x2bc276b) + 4], bytes.fromhex('4883f803'))
        bad = patched(self.data, 0x2bc276e, b'\x02')
        self.assertNotEqual(self._serialize(bad, 0, main, 5), tool.recon_serialize(tool.SERIALIZERS[0], 0, main, 5, 0, None))

    def _off(self, va):
        s = tool.Image(self.data).section_of(va)
        return s['offset'] + va - s['address']

    def test_flag_byte_two_is_mixed_encoding(self):
        hip3 = {0: 0, 0x30: 0, 0x78: 0, 0x90: tool.NONE_90}
        data, log, _, _ = tool.recon_serialize(tool.SERIALIZERS[0], 2, hip3, 64, 0, None)
        self.assertIn(('map_header', 3), log)
        self.assertNotIn(b'limits', data)
        rows = [r for r in self.result['serializer'] if r[1] == 2 and r[2] == 'Main']
        self.assertTrue(rows)
        self.assertTrue(all(r[6].startswith('81a44d61696eb4') or r[6].startswith('a36d6f6881a44d61696eb4') for r in rows))

    def test_entries_are_fde_starts(self):
        for row in self.result['functions']:
            self.assertGreater(row['decoded_bytes'], 0)
            self.assertLessEqual(row['decoded_bytes'], row['fde_bytes'])
        self.assertEqual(struct.calcsize('<Q'), 8)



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
        self.assertEqual(tool.u64(-1), (1 << 64) - 1)
        self.assertEqual(tool.sx(0x80, 8), -128)
        self.assertEqual(tool.sx(0x7f, 8), 127)
        self.assertEqual(tool.sx(0xffffffff, 32), -1)
        self.assertEqual(tool.sx(1 << 63, 64), -(1 << 63))
        self.assertEqual(tool.sx(1, 1), -1)
        self.assertEqual(tool.recon_classify(b'Main'), 0)
        self.assertEqual(tool.recon_visitor(b'Hip3'), ('ok', 0x109))
        self.assertEqual(tool.esc(b'\x01'), '01')
        self.assertEqual(tool.fmt_log([('grow', 1, 2)]), 'grow(1+2)')
        self.assertEqual(tool.tsv(['a'], [['b']]), 'a\nb\n')
        for fn, args in ((tool.u64, (True,)),
                         (tool.u64, (Va(1),)),
                         (tool.sx, (True, 8)),
                         (tool.sx, (0x80, Va(8))),
                         (tool.sx, (0x100, 8)),
                         (tool.sx, (-1, 8)),
                         (tool.sx, (0x80, 7)),
                         (tool.sx, (1, 0)),
                         (tool.sx, (1, -8)),
                         (tool.sx, (1, 65)),
                         (tool.sx, (1 << 64, 64)),
                         (tool.recon_classify, (Blob(b'Main'),)),
                         (tool.recon_classify, (bytearray(b'Main'),)),
                         (tool.recon_visitor, (Blob(b'Hip3'),)),
                         (tool.esc, (Blob(b'\x01'),)),
                         (tool.esc, (bytearray(b'\x01'),)),
                         (tool.fmt_log, (Keys([('grow', 1, 2)]),)),
                         (tool.build, (Blob(b'x'),)),
                         (tool.build, (bytearray(b'x'),)),
                         (tool.tsv, (Keys(['a']), [['b']])),
                         (tool.tsv, (['a'], Keys([['b']]))),
                         (tool.render, (Map({'a': 1}),))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)

    def test_recon_serialize_exact_operands(self):
        class Map(dict):
            pass
        copy = tool.SERIALIZERS[0]
        main = {0: tool.NICHE_MAIN, 0x30: 0, 0x78: 0, 0x90: tool.NONE_90}
        data, log, end, result = tool.recon_serialize(copy, 0, main, 64, 0, None)
        self.assertEqual(data, b'\x81\xa4Main\x94')
        self.assertEqual(result[0], tool.OK_WORD)
        hip3 = {0: 0, 0x30: 0, 0x78: 1, 0x90: tool.NONE_90}
        for args in ((Map(copy), 0, main, 64, 0, None),
                     (copy, True, main, 64, 0, None),
                     (copy, 1.0, main, 64, 0, None),
                     (copy, 0, Map(main), 64, 0, None),
                     (copy, 1, {0: 0, 0x30: True, 0x78: 0, 0x90: tool.NONE_90}, 64, 0, None),
                     (copy, 1, {True: 0, 0x30: 0, 0x78: 0, 0x90: tool.NONE_90}, 64, 0, None),
                     (copy, 0, main, 64.0, 0, None),
                     (copy, 0, main, 64, True, None),
                     (copy, 0, main, 64, 0, True),
                     (copy, 0, main, 64, 0, 1.0),
                     (copy, 0, main, 64, 0, None, False),
                     (copy, 0, main, 64, 0, None, Map({}))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                tool.recon_serialize(*args)
        self.assertEqual(tool.recon_serialize(copy, 1, hip3, 64, 0, None)[0],
                         b'\x81\xa4Hip3\xa6limits\xa6schema\xa5state')


class DeletedImageFieldTests(unittest.TestCase):
    def make_image(self):
        img = object.__new__(tool.Image)
        img.data = bytes(64)
        img.secs = [dict(name='.text', type=1, address=0x1000, size=64, offset=0)]
        img.rela = dict(name='.rela.dyn', type=4, address=0x2000, size=24, offset=0)
        return img

    def test_deleted_image_fields_refused(self):
        img = self.make_image()
        self.assertEqual(img.section_of(0x1000)['name'], '.text')
        self.assertEqual(img.read(0x1000, 4), bytes(4))
        self.assertEqual(img.relative_addends(set()), {})
        for field, call in (('secs', lambda i: i.section_of(0x1000)),
                            ('data', lambda i: i.read(0x1000, 4)),
                            ('rela', lambda i: i.relative_addends(set())),
                            ('data', lambda i: i.relative_addends(set()))):
            img = self.make_image()
            delattr(img, field)
            with self.assertRaises(ValueError):
                call(img)


class DexKindStateCodecSurrogateRender1645Test(unittest.TestCase):
    def test_render_refuses_surrogate_text_1645(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 (or an unencodable TSV cell)
        # instead of refusing.
        exact = {'functions': [{'a': 'x'}], 'instructions': [], 'roles': [], 'literals': [], 'visitor_literals': [], 'variant_tables': [], 'serializer': [], 'failures': [], 'visitor': [], 'paths': [], 'negatives': [], 'summary': {'a': 'x'}}
        self.assertEqual(tool.render(exact)['summary.json'],
                         '{\n  "a": "x"\n}\n')
        for bad in (dict(exact, summary={'a': '\ud800'}),
                    dict(exact, summary={'\ud800': 1}),
                    dict(exact, summary={'a': ['\udfff']}),
                    dict(exact, paths=[('\ud800',)])):
            with self.assertRaises(ValueError):
                tool.render(bad)


class PinnedConstants0715Test(unittest.TestCase):
    def test_pinned_constants_refused_0715(self):
        # MASK=255 wrapped u64 at a byte; NAMES swapped
        # spelled Main tag 1; a mutated MAIN_KEYS entry
        # wrote another field key; PREFIX_KEY rebound
        # wrote another prefix; NICHE_MAIN/NONE_90
        # rebound selected the other variant or read an
        # absent +0x90 present; OK_WORD/PATTERN/ERR/
        # ERR_KEY rebound spelled another result. The
        # names could be rebound, mutated or deleted
        # unchecked.
        names = ('MASK', 'NAMES', 'MAIN_KEYS', 'HIP3_KEYS',
                 'PREFIX_KEY', 'NICHE_MAIN', 'NONE_90',
                 'OK_WORD', 'PATTERN', 'ERR', 'ERR_KEY')
        saved = {name: getattr(tool, name) for name in names}
        copy = tool.SERIALIZERS[0]
        main = {0: saved['NICHE_MAIN'], 0x30: 0, 0x78: 0,
                0x90: saved['NONE_90']}
        try:
            for field in names:
                setattr(tool, field, object())
                try:
                    with self.assertRaisesRegex(
                            ValueError, 'not the pinned value'):
                        tool.recon_serialize(copy, 0, main, 64, 0,
                                             None)
                finally:
                    setattr(tool, field, saved[field])
            tool.NAMES = (b'Hip3', b'Main')
            try:
                with self.assertRaisesRegex(
                        ValueError, 'not the pinned value'):
                    tool.recon_classify(b'Main')
            finally:
                tool.NAMES = saved['NAMES']
            tool.MAIN_KEYS['f3'] = b'x'
            try:
                with self.assertRaisesRegex(
                        ValueError, 'not the pinned value'):
                    tool.recon_serialize(copy, 1, main, 64, 0, None)
            finally:
                tool.MAIN_KEYS['f3'] = b'reset_recent_oi_bucket_guard'
            del tool.OK_WORD
            try:
                with self.assertRaisesRegex(
                        ValueError, 'not the pinned value'):
                    tool.recon_serialize(copy, 0, main, 64, 0, None)
            finally:
                tool.OK_WORD = saved['OK_WORD']
        finally:
            for name, value in saved.items():
                setattr(tool, name, value)
        self.assertEqual(tool.u64(-1), (1 << 64) - 1)
        self.assertEqual(tool.recon_classify(b'Main'), 0)
        self.assertEqual(tool.recon_visitor(b'Hip3'), ('ok', 0x109))
        data, log, end, result = tool.recon_serialize(
            copy, 0, main, 64, 0, None)
        self.assertEqual(data, b'\x81\xa4Main\x94')
        self.assertEqual(result, (saved['OK_WORD'], saved['PATTERN'],
                                  saved['PATTERN']))
        hip3 = {0: 0, 0x30: 0, 0x78: 1, 0x90: saved['NONE_90']}
        self.assertEqual(
            tool.recon_serialize(copy, 1, hip3, 64, 0, None)[0],
            b'\x81\xa4Hip3\xa6limits\xa6schema\xa5state')


if __name__ == '__main__':
    unittest.main()
