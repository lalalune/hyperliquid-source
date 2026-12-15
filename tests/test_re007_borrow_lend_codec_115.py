import hashlib
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import re007_borrow_lend_codec_115 as codec  # noqa: E402

PACKET = ROOT / 'research/work-items/RE-007-borrow-lend-codec-115'
DATA = codec.TARGET.read_bytes()
IMAGE = codec.Image(DATA)
STUB_FOR_ROLE = {'grow': codec.grow_stub, 'lossy': codec.lossy_stub, 'free': codec.free_stub,
                 'unknown_variant_result': codec.unknown_ptr_stub, 'unknown_variant_tagged': codec.unknown_fill_stub,
                 'unknown_field_result': codec.unknown_ptr_stub, 'unknown_field_tagged': codec.unknown_fill_stub}


def file_offset(va):
    s = IMAGE.section_of(va)
    return s['offset'] + va - s['address']


def visitor(va):
    for row in codec.VISITORS:
        if row[0] == va:
            return row
    raise KeyError(va)


class BorrowLendCodec115(unittest.TestCase):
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

    def visit(self, va, text, image=IMAGE, stubs=None, pool=None):
        _, fam, kind, form, kind_of_codec = visitor(va)
        if pool is None:
            pool = codec.CODEC_POOLS[kind_of_codec][fam - 1]
        got, _ = codec.run_visitor(image, va, kind, form, kind_of_codec, self.stubs if stubs is None else stubs,
                                   self.roles, text, pool)
        return got

    def test_digest(self):
        self.assertEqual(hashlib.sha256(DATA).hexdigest(), codec.SHA115)

    def test_reconstruction_matches_every_case(self):
        s = self.result['summary']
        self.assertTrue(s['reconstruction_matches_all'])
        self.assertEqual((s['serializer_matches'], s['serializer_cases']), (1008, 1008))
        self.assertEqual((s['visitor_matches'], s['visitor_cases']), (48276, 48276))
        self.assertEqual(s['visitor_inputs'], 2682)
        self.assertEqual(s['accepted_inputs'], 7)
        self.assertEqual(s['functions'], 21)
        self.assertEqual(sorted(k for k, v in s['callees'].items() if v == 'grow'),
                         ['0x231e050', '0x43bd910', '0x5963a10'])
        self.assertEqual(sorted(k for k, v in s['callees'].items() if v.startswith('unknown_field')),
                         ['0x17fbab0', '0x2cf1270', '0x2f7fe00', '0x45a8ef0', '0x47d2c90'])
        self.assertEqual(len(s['unchecked_dispatch_heads']), 3)

    def test_every_negative_control_is_caught(self):
        self.assertTrue(self.result['summary']['all_negative_controls_caught'])
        self.assertEqual(len(self.result['negatives']), 12)
        for family, name, mismatches, cases in self.result['negatives']:
            self.assertGreater(mismatches, 0, name)
            self.assertLessEqual(mismatches, cases)

    def test_packet_files_are_byte_identical(self):
        on_disk = sorted(p.name for p in PACKET.iterdir() if p.name not in ('README.md', 'MANIFEST.sha256'))
        self.assertEqual(on_disk, sorted(self.files))
        for name, text in self.files.items():
            self.assertEqual((PACKET / name).read_bytes(), text.encode('ascii'), name)

    def test_manifest(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        names = sorted(n for _, n in rows)
        self.assertEqual(names, sorted(p.name for p in PACKET.iterdir() if p.name != 'MANIFEST.sha256'))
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

    def test_known_operation_visitor_outputs(self):
        for tag, name in enumerate(codec.NAMES):
            self.assertEqual(self.visit(0x2691150, name), ('ok', tag, None, False))
            self.assertEqual(self.visit(0x2691210, name), ('ok', 9 | tag << 8, None, False))
            self.assertEqual(self.visit(0x2690e20, name), ('ok', tag, None, False))
            self.assertEqual(self.visit(0x2690fb0, name), ('ok', 9 | tag << 8, None, False))
        for bad in (b'Borrow', b'SUPPLY', b'repays', b'withdra', b'operation', b''):
            self.assertEqual(self.visit(0x2691150, bad), ('err', None, bad, False))

    def test_known_field_visitor_outputs(self):
        for tag, name in enumerate(codec.FIELD_NAMES):
            self.assertEqual(self.visit(0x2869450, name), ('ok', 9 | tag << 8, None, False))
            self.assertEqual(self.visit(0x28691a0, name), ('ok', tag, None, False))
        # an unknown key is an error (deny_unknown_fields), not an ignored field
        for bad in (b'borrow', b'Token', b'amounts', b'operatio', b'asset', b''):
            self.assertEqual(self.visit(0x2869450, bad), ('err', None, bad, False))
            self.assertEqual(self.visit(0x28691a0, bad)[0], 'err')

    def test_bytes_visitor_reports_lossy_text_and_frees_it(self):
        bad = b'rep\xff'
        self.assertEqual(self.visit(0x2690e20, bad), ('err', None, b'rep\xef\xbf\xbd', True))
        self.assertEqual(self.visit(0x2690fb0, bad), ('err', None, b'rep\xef\xbf\xbd', True))
        self.assertEqual(self.visit(0x28692f0, bad), ('err', None, b'rep\xef\xbf\xbd', True))
        # the str visitor reports the bytes as given and frees nothing
        self.assertEqual(self.visit(0x2691150, bad), ('err', None, bad, False))
        # valid UTF-8 that is not a name: borrowed text, no free
        self.assertEqual(self.visit(0x2690e20, b'rep\xc3\xa9'), ('err', None, b'rep\xc3\xa9', False))

    def test_known_serializer_outputs(self):
        for va in codec.SERIALIZERS:
            got = codec.run_serializer(IMAGE, va, self.stubs, 3, 64, 0)
            self.assertEqual(got[0], b'\xa8withdraw')
            self.assertEqual(got[1], [])
            self.assertEqual(got[3], codec.OK_WORD)
            # empty vector: the marker grow leaves capacity 8 (stub doubling, minimum 8), so the
            # 6-byte borrow fits and the 8-byte withdraw needs a second reserve
            self.assertEqual(codec.run_serializer(IMAGE, va, self.stubs, 0, 0, 0)[1], [(0, 1)])
            self.assertEqual(codec.run_serializer(IMAGE, va, self.stubs, 3, 0, 0)[1], [(0, 1), (1, 8)])

    def test_jump_tables_read_from_bytes(self):
        rows = self.result['jump_tables']
        self.assertEqual(len(rows), 12)
        for ser, table, tag, row_va, rel, arm, name in rows:
            got = struct.unpack('<i', IMAGE.read(int(row_va, 16), 4))[0]
            self.assertEqual(got, rel)
            self.assertEqual(int(table, 16) + rel, int(arm, 16))
            self.assertEqual(name, codec.NAMES[tag].decode())

    def test_mutated_jump_table_is_detected(self):
        rows = [r for r in self.result['jump_tables'] if r[0] == '0x269b7b0']
        row0, row2 = int(rows[0][3], 16), int(rows[2][3], 16)
        img = self.mutated_image(row0, IMAGE.read(row2, 4))
        got = codec.run_serializer(img, 0x269b7b0, self.stubs, 0, 64, 0)
        self.assertEqual(got[0], b'\xa5repay')
        self.assertNotEqual(got[0], codec.recon_serialize(0, 64, 0)[0])

    def test_checked_dispatch_head_is_rejected(self):
        rows = codec.linear(IMAGE, 0x269b7b0, 0x269ba62)
        self.assertEqual([r.op for r in codec.dispatch_head(rows, 0x269b7b0)][-4:], ['lea', 'movsxd', 'add', 'jmpind'])
        # Turn the table load into a compare: the head rule must refuse it.
        movsxd = [r for r in rows[:8] if r.op == 'movsxd'][0]
        img = self.mutated_image(movsxd.va, bytes.fromhex('483b0c8e'), expect=movsxd.raw)
        with self.assertRaises(codec.Reject):
            codec.dispatch_head(codec.linear(img, 0x269b7b0, 0x269ba62), 0x269b7b0)

    def test_mutated_name_byte_is_detected(self):
        # 0x269115f: mov $0x72726f62 ('borr'); make the 'b' a 'B'.
        img = self.mutated_image(0x2691160, b'B', expect=b'b')
        self.assertEqual(self.visit(0x2691150, b'borrow', image=img)[0], 'err')
        self.assertEqual(self.visit(0x2691150, b'Borrow', image=img), ('ok', 0, None, False))

    def test_mutated_field_name_is_detected(self):
        # 0x286945c: movabs 'operatio'; make the 'o' an 'O'.
        img = self.mutated_image(0x286945e, b'O', expect=b'o')
        self.assertEqual(self.visit(0x2869450, b'operation', image=img)[0], 'err')
        self.assertEqual(self.visit(0x2869450, b'operation')[0], 'ok')

    def test_mutated_reserve_bound_is_detected(self):
        # 0x269b7ec: cmp $0x5,%rcx / jbe on the borrow arm; make the bound 4.
        self.assertEqual(DATA[file_offset(0x269b7ec):file_offset(0x269b7ec) + 4], bytes.fromhex('4883f905'))
        img = self.mutated_image(0x269b7ef, b'\x04', expect=b'\x05')
        got = codec.run_serializer(img, 0x269b7b0, self.stubs, 0, 6, 0)
        self.assertNotEqual(got[1], codec.recon_serialize(0, 6, 0)[1])

    def test_unsupported_bytes_rejected(self):
        img = self.mutated_image(0x2691150, b'\x0f\x0b')  # ud2
        with self.assertRaises(codec.Reject):
            self.visit(0x2691150, b'borrow', image=img)

    def test_unmodelled_call_rejected(self):
        with self.assertRaises(codec.Reject):
            self.visit(0x2691150, b'borrox', stubs={})

    def test_wrong_pool_argument_rejected(self):
        with self.assertRaises(codec.Reject):
            self.visit(0x2691150, b'borrox', pool=0x6479b90)
        with self.assertRaises(codec.Reject):
            self.visit(0x2869450, b'tokens', pool=0x6437378)

    def test_store_outside_scratch_rejected(self):
        m = codec.Machine(IMAGE, {})
        with self.assertRaises(codec.Reject):
            m.store(0x6437378, 0, 1)

    def test_out_of_range_address_rejected(self):
        with self.assertRaises(codec.Reject):
            IMAGE.read(0xffff_ffff_0000, 1)

    def test_name_pools_read_from_relocations(self):
        rows = self.result['variant_tables']
        self.assertEqual(len(rows), 21)
        want = [n.decode() for n in codec.NAMES] * 3 + [n.decode() for n in codec.FIELD_NAMES] * 3
        self.assertEqual([r[7] for r in rows], want)
        for kind, pool, index, slot, pos, va, length, text in rows:
            r_off, r_info, r_add = struct.unpack_from('<QQq', DATA, int(pos, 16))
            self.assertEqual((r_off, r_info & 0xffffffff, r_add), (int(slot, 16), 8, int(va, 16)))
            self.assertEqual(IMAGE.read(int(va, 16), length).decode(), text)

    def test_wrong_reconstructions_disagree(self):
        names = codec.NAMES
        self.assertEqual(codec.wrong_prefix(b'borrowx', names), 0)
        self.assertIsNone(codec.recon_classify(b'borrowx'))
        self.assertEqual(codec.wrong_casefold(b'REPAY', names), 2)
        self.assertNotEqual(codec.wrong_swap(b'borrow', names), codec.recon_classify(b'borrow'))
        self.assertEqual(codec.wrong_first4(b'borrxx', names), 0)
        self.assertEqual(codec.wrong_length_only(b'supply', names), 0)
        self.assertEqual(codec.wrong_first_byte(b'bxxxxx', names), 0)
        self.assertEqual(codec.wrong_field_ignored('str', 'tagged', b'asset', codec.FIELD_NAMES),
                         ('ok', 9 | 3 << 8, None, False))
        self.assertNotEqual(codec.wrong_serialize_order(1, 64, 0), codec.recon_serialize(1, 64, 0))
        self.assertNotEqual(codec.wrong_raw_error('bytes', 'result', b'\xff', names),
                            codec.recon_visitor('bytes', 'result', b'\xff'))


# ---- exact-record tests (appended) ----


def _crafted_image(raw=b'\xc3' + b'\x00' * 63):
    img = codec.Image.__new__(codec.Image)
    img.data = bytes(raw)
    img.secs = [dict(name='.text', type=1, flags=6, address=0x1000, offset=0, size=len(raw))]
    img.rela = dict(name='.rela.dyn', type=4, flags=2, address=0x2000, offset=len(raw), size=0)
    img.cache = {}
    return img


class ExactRecordTests(unittest.TestCase):
    def test_words_and_serializer_records_are_exact(self):
        self.assertEqual(codec.u64(-1), (1 << 64) - 1)  # exact-int wrap is machine semantics
        self.assertEqual(codec.sx(255, 8), -1)
        for fn in (lambda: codec.u64(True), lambda: codec.u64(1.0), lambda: codec.sx(1, True),
                   lambda: codec.sx(True, 8),
                   lambda: codec.recon_serialize(True, 64, 0), lambda: codec.recon_serialize(-1, 64, 0),
                   lambda: codec.recon_serialize(4, 64, 0), lambda: codec.recon_serialize(256, 64, 0),
                   lambda: codec.recon_serialize(1.0, 64, 0),
                   lambda: codec.recon_serialize(0, -1, 0), lambda: codec.recon_serialize(0, 1.0, 0),
                   lambda: codec.recon_serialize(0, True, 5), lambda: codec.recon_serialize(0, 64, -1),
                   lambda: codec.recon_serialize(0, 2, 9), lambda: codec.recon_serialize(0, 64, True),
                   lambda: codec.wrong_serialize_marker(4, 64, 0),
                   lambda: codec.wrong_serialize_order(True, 64, 0)):
            with self.assertRaises(codec.Reject):
                fn()
        self.assertEqual(codec.recon_serialize(1, 7, 7)[0], b'\xa6supply')

    def test_classify_and_visitor_records_are_exact(self):
        for fn in (lambda: codec.recon_classify(bytearray(b'borrow')),
                   lambda: codec.recon_classify('borrow'),
                   lambda: codec.recon_classify(memoryview(b'borrow')),
                   lambda: codec.recon_classify(b'b', names=b'borrow'),
                   lambda: codec.recon_classify(b'borrow', names=(b'borrow', b'borrow')),
                   lambda: codec.recon_classify(b'borrow', names=[b'borrow']),
                   lambda: codec.recon_classify(b'borrow', names=('borrow',)),
                   lambda: codec.recon_classify(b'borrow', names=None),
                   lambda: codec.lossy(bytearray(b'borrow')), lambda: codec.lossy('borrow'),
                   lambda: codec.recon_visitor('str', 'result', bytearray(b'borrow')),
                   lambda: codec.recon_visitor('bogus', 'result', b'xx'),
                   lambda: codec.recon_visitor('str', 'bogus', b'borrow'),
                   lambda: codec.recon_visitor('str', 'tagged', b'xx', classify=lambda t, n: True),
                   lambda: codec.recon_visitor('str', 'tagged', b'xx', classify=lambda t, n: 4),
                   lambda: codec.recon_visitor('str', 'result', b'xx', classify=lambda t, n: -1),
                   lambda: codec.recon_visitor('str', 'tagged', b'xx', classify=lambda t, n: 1.0),
                   lambda: codec.recon_visitor('str', 'tagged', b'xx', classify=lambda t, n: 3, names=(b'a',)),
                   lambda: codec.wrong_prefix(bytearray(b'borrowx'), codec.NAMES),
                   lambda: codec.wrong_prefix(b'borrowx', b'borrow'),
                   lambda: codec.wrong_casefold('BORROW', codec.NAMES),
                   lambda: codec.wrong_field_ignored('bogus', 'tagged', b'asset', codec.FIELD_NAMES),
                   lambda: codec.esc(None), lambda: codec.esc(bytearray(b'ab')), lambda: codec.esc('ab')):
            with self.assertRaises(codec.Reject):
                fn()
        self.assertEqual(codec.recon_classify(b'repay'), 2)
        self.assertEqual(codec.recon_visitor('bytes', 'result', b'withdraw'), ('ok', 3, None, False))
        self.assertEqual(codec.recon_visitor('str', 'tagged', b'amount', names=codec.FIELD_NAMES), ('ok', 521, None, False))
        self.assertEqual(codec.wrong_field_ignored('str', 'tagged', b'asset', codec.FIELD_NAMES), ('ok', 777, None, False))
        self.assertEqual(codec.recon_visitor('bytes', 'tagged', b'\xff'), ('err', None, b'\xef\xbf\xbd', True))

    def test_machine_records_are_exact(self):
        m = codec.Machine(_crafted_image(), {})
        for fn in (lambda: m.store(0x20000000, -1, 1), lambda: m.store(0x20000000, 256, 1),
                   lambda: m.store(0x20000000, 0x112233, 3), lambda: m.load(0x20000000, 0),
                   lambda: m.load(0x20000000, True), lambda: m.load(True, 1),
                   lambda: m.store(0x20000000, 1, -1), lambda: m.get(('reg', True), 2),
                   lambda: m.get(('bogus',), 8), lambda: m.put(('reg', 1), 1.5, 8),
                   lambda: m.put(('reg', 1), 0x11223344, 3), lambda: m.setflags(0x800000, 3, cf=1),
                   lambda: m.setflags(0, 8, cf=1), lambda: m.ea(('mem', None, 1, True, 0, False)),
                   lambda: m.ea(('mem', True, None, 1, 0, False)), lambda: m.xget(('bogus',)),
                   lambda: m.run(0x1000, limit=True), lambda: m.run(0x1000, limit=1.0),
                   lambda: m.run(4096.0, limit=5)):
            with self.assertRaises(codec.Reject):
                fn()
        m.store(0x20000000, 0x41, 1)
        self.assertEqual(m.load(0x20000000, 1), 0x41)
        m.put(('reg', 1), 0x1234, 2)
        self.assertEqual(m.get(('reg', 1), 2), 0x1234)

    def test_stub_returns_and_push_are_exact(self):
        img = _crafted_image(b'\xe8\x00\x00\x00\x00\xc3' + b'\x00' * 58)
        for bad in (1.5, True, (1, 2, 3)):
            m = codec.Machine(img, {0x1005: lambda mm, a, v=bad: v})
            with self.assertRaises(codec.Reject):
                m.run(0x1000, limit=10)
            self.assertEqual(m.calls, [])
        img = _crafted_image(b'\xe8\x00\x00\x00\x00\x50\xc3' + b'\x00' * 57)
        m = codec.Machine(img, {0x1005: lambda mm, a: (mm.regs.__setitem__(4, 0x10000004), 0)[1]})
        with self.assertRaises(codec.Reject):
            m.run(0x1000, limit=20)
        self.assertEqual(m.regs[4], 0x10000004)

    def test_stub_arguments_are_exact_and_atomic(self):
        m = codec.Machine(_crafted_image(), {})
        m.store(codec.VEC_BASE, 8, 8)
        for fn in (lambda: codec.grow_stub(m, (codec.VEC_BASE, 8, 1, True, 1)),
                   lambda: codec.grow_stub(m, (codec.VEC_BASE, 8, 1.0, 1, 1)),
                   lambda: codec.lossy_stub(m, (0x20000100, 0x20000000, True, 0, 0)),
                   lambda: codec.free_stub(m, ()), lambda: codec.unknown_ptr_stub(m, ()),
                   lambda: codec.unknown_fill_stub(m, (0x7ffffff8, 0, 0, 0, 0))):
            with self.assertRaises(codec.Reject):
                fn()
        self.assertEqual(m.load(codec.VEC_BASE, 8), 8)
        self.assertFalse(any(a >= 0x7ffffff8 for a in m.mem))
        m.store(0x20000000, 0xff, 1)
        with self.assertRaises(codec.Reject):
            codec.lossy_stub(m, (0x7ffffff8, 0x20000000, 1, 0, 0))
        self.assertFalse(any(a >= 0x7ffffff8 for a in m.mem))
        self.assertEqual(codec.grow_stub(m, (codec.VEC_BASE, 8, 1, 1, 1)), 0)
        self.assertEqual(m.load(codec.VEC_BASE, 8), 16)

    def test_insn_decode_and_linear_records_are_exact(self):
        with self.assertRaises(codec.Reject):
            codec.Insn(op='ret', bogus=1)
        img = _crafted_image()
        ins = codec.decode(img, 0x1000)
        self.assertEqual(ins.op, 'ret')
        img.cache[0x1000] = codec.Insn(va=0x1000, length=1, raw=b'\x90', op='ret', w=False, size=8)
        with self.assertRaises(codec.Reject):
            codec.decode(img, 0x1000)
        for fn in (lambda: codec.decode(_crafted_image(), True), lambda: codec.decode(_crafted_image(), 4096.0),
                   lambda: codec.linear(_crafted_image(), 0x1010, 0x1000),
                   lambda: codec.linear(_crafted_image(), 0x1000, 4097.0)):
            with self.assertRaises(codec.Reject):
                fn()
        self.assertEqual([r.op for r in codec.linear(_crafted_image(), 0x1000, 0x1001)], ['ret'])

    def test_driver_and_render_records_are_exact(self):
        ret = lambda: _crafted_image(b'\x48\x89\xf8\xc3' + b'\x00' * 60)
        for fn in (lambda: codec.run_serializer(ret(), 0x1000, {}, 4, 64, 0),
                   lambda: codec.run_serializer(ret(), 0x1000, {}, 256, 64, 0),
                   lambda: codec.run_serializer(ret(), 0x1000, {}, 0, -1, 0),
                   lambda: codec.run_serializer(ret(), 0x1000, {}, 0, 1.0, 0),
                   lambda: codec.run_serializer(ret(), 0x1000, {}, 0, 2, 9),
                   lambda: codec.run_visitor(ret(), 0x1000, 'str', 'tagged', 'variant', {}, {}, 'borrow', 0x6437378),
                   lambda: codec.run_visitor(ret(), 0x1000, 'str', 'tagged', 'variant', {}, {}, bytearray(b'borrow'), 0x6437378),
                   lambda: codec.run_visitor(ret(), 0x1000, 'bogus', 'tagged', 'variant', {}, {}, b'borrow', 0x6437378),
                   lambda: codec.run_visitor(ret(), 0x1000, 'str', 'bogus', 'variant', {}, {}, b'borrow', 0x6437378),
                   lambda: codec.run_visitor(ret(), 0x1000, 'str', 'tagged', 'bogus', {}, {}, b'borrow', 0x6437378),
                   lambda: codec.run_visitor(_crafted_image(b'\xe8\x00\x00\x00\x00\xc3' + b'\x00' * 59),
                                              0x1000, 'str', 'tagged', 'variant', {0x1005: codec.unknown_fill_stub}, {}, b'xx', 0x6437378),
                   lambda: codec.dispatch_head([object()], 0x1000),
                   lambda: codec.dispatch_head([], 4096.0),
                   lambda: codec.build('x'), lambda: codec.build(bytearray(b'x')),
                   lambda: codec.tsv(('a',), [(True,)]), lambda: codec.tsv(('a',), [(1.5,)]),
                   lambda: codec.tsv(('a', 'b'), [(1,)]), lambda: codec.render({}),
                   lambda: codec.render({'functions': []})):
            with self.assertRaises(codec.Reject):
                fn()
        got = codec.run_serializer(ret(), 0x1000, {}, 1, 64, 0)
        self.assertEqual(got[2], 0)
        img = _crafted_image(b'\xff\x24\xc5\x00\x10\x00\x00\xc3' + b'\x00' * 56)
        self.assertEqual([r.op for r in codec.dispatch_head(codec.linear(img, 0x1000, 0x1008), 0x1000)], ['jmpind'])
        self.assertEqual(codec.tsv(('a', 'b'), [(1, 'x')]), 'a\tb\n1\tx\n')

if __name__ == '__main__':
    unittest.main()
