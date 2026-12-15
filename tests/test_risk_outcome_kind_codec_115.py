import hashlib
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import risk_outcome_kind_codec_115 as codec  # noqa: E402

PACKET = ROOT / 'research/work-items/risk-outcome-kind-codec-115'
DATA = codec.TARGET.read_bytes()
IMAGE = codec.Image(DATA)
STUB_FOR_ROLE = {'lossy': codec.lossy_stub, 'free': codec.free_stub,
                 'unknown_variant_tagged': codec.unknown_fill_stub}

STR1, BYTES1 = 0x25d3ca0, 0x25d3a80
KEY1, IDENT1, KEY2, IDENT2 = 0x1debf40, 0x1e21040, 0x3f7ea60, 0x3fba720


def file_offset(va):
    s = IMAGE.section_of(va)
    return s['offset'] + va - s['address']


def visitor(va):
    for row in codec.VISITORS:
        if row[0] == va:
            return row
    raise KeyError(va)


class RiskOutcomeKindCodec115(unittest.TestCase):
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
        cls.ends = {int(f['entry'], 16): int(f['fde_end'], 16) for f in cls.result['functions']}
        cls.codes = {int(k, 16): v for k, v in cls.result['summary']['reader_error_codes'].items()}
    setUpClass = classmethod(_setup)

    def mutated_image(self, va, data, expect=None):
        off = file_offset(va)
        if expect is not None:
            self.assertEqual(DATA[off:off + len(expect)], expect)
        raw = bytearray(DATA)
        raw[off:off + len(data)] = data
        return codec.Image(bytes(raw))

    def visit(self, va, text, image=IMAGE, stubs=None, pool=None):
        _, fam, kind, form, which = visitor(va)
        if pool is None:
            pool = codec.CODEC_POOLS[which][fam - 1]
        got, _ = codec.run_visitor(image, va, kind, form, which, self.stubs if stubs is None else stubs,
                                   self.roles, text, pool)
        return got

    def read(self, va, text, image=IMAGE):
        rows = codec.linear(image, va, self.ends[va])
        roles = codec.bind_reader_roles(image, rows, va)
        return codec.run_reader(image, va, roles, text)[0]

    def recon(self, va, text):
        fam, kind = [(f, k) for v, f, k in codec.READERS if v == va][0]
        expected = {IDENT1: 0x6423c60, IDENT2: 0x647f038}.get(va)
        return codec.recon_reader(kind, text, codec.VARIANT_POOLS[fam - 1], expected, self.codes[va])

    def test_digest(self):
        self.assertEqual(hashlib.sha256(DATA).hexdigest(), codec.SHA115)

    def test_reconstruction_matches_every_case(self):
        s = self.result['summary']
        self.assertTrue(s['reconstruction_matches_all'])
        self.assertEqual((s['reader_matches'], s['reader_cases']), (20920, 20920))
        self.assertEqual((s['visitor_matches'], s['visitor_cases']), (13998, 13998))
        self.assertEqual(s['reader_inputs'], 5230)
        self.assertEqual(s['visitor_inputs'], 2333)
        self.assertEqual(s['accepted_inputs'], 3)
        self.assertEqual(s['functions'], 10)
        self.assertEqual(s['reader_ok_inputs'], {'0x1debf40': 36, '0x1e21040': 110, '0x3f7ea60': 36, '0x3fba720': 110})
        self.assertEqual(sorted(k for k, v in s['callees'].items() if v == 'unknown_variant_tagged'),
                         ['0x17fbba0', '0x2f7fef0', '0x47d2d80'])
        self.assertEqual(sorted(k for k, v in s['callees'].items() if v == 'reader_parse_str'), ['slot:0x64e08f8'])

    def test_reader_error_codes_read_from_bytes(self):
        for va in (KEY1, KEY2):
            self.assertEqual(self.codes[va], {'eof': 3, 'close': 10, 'other': 17, 'colon': 6})
        for va in (IDENT1, IDENT2):
            self.assertEqual(self.codes[va], {'eof': 5})
        for va, fam, kind, exit_name, at, value in self.result['reader_codes']:
            if exit_name in codec.READER_EXITS[kind]:
                # 48 c7 04 24 imm32 / 48 c7 44 24 disp8 imm32: the immediate is the last four bytes
                raw = codec.decode(IMAGE, int(at, 16)).raw
                self.assertEqual(struct.unpack('<I', raw[-4:])[0], int(value))

    def test_every_negative_control_is_caught(self):
        self.assertTrue(self.result['summary']['all_negative_controls_caught'])
        self.assertEqual(len(self.result['negatives']), 16)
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

    def test_known_visitor_outputs(self):
        for va in [v[0] for v in codec.VISITORS]:
            for tag, name in enumerate(codec.NAMES):
                self.assertEqual(self.visit(va, name), ('ok', 9 | tag << 8, None, False))
            for bad in (b'question', b'Questio', b'Questionx', b'StandaloneOutcomE', b'QuestionOutcomes',
                        b'Standalone', b'', b'QuestionOutcom\x00'):
                self.assertEqual(self.visit(va, bad), ('err', None, bad, False))

    def test_bytes_visitor_reports_lossy_text_and_frees_it(self):
        bad = b'Quest\xffon'
        self.assertEqual(self.visit(BYTES1, bad), ('err', None, b'Quest\xef\xbf\xbdon', True))
        self.assertEqual(self.visit(STR1, bad), ('err', None, bad, False))

    def test_known_reader_outputs(self):
        for va in (KEY1, KEY2):
            self.assertEqual(self.read(va, b' "Question" : 7'), ('ok', 1, 13))
            self.assertEqual(self.read(va, b'"StandaloneOutcome":'), ('ok', 0, 20))
            self.assertEqual(self.read(va, b'"QuestionOutcome"'), ('err', ('peek_error', 3, 17), 17))
            self.assertEqual(self.read(va, b'"QuestionOutcome";'), ('err', ('peek_error', 6, 17), 17))
            self.assertEqual(self.read(va, b'  }'), ('err', ('peek_error', 10, 2), 2))
            self.assertEqual(self.read(va, b'\x0b"Question":'), ('err', ('peek_error', 17, 0), 0))
            self.assertEqual(self.read(va, b''), ('err', ('peek_error', 3, 0), 0))
            self.assertEqual(self.read(va, b'"Quest\\ion":')[1], ('fix_position', ('scan', 6)))
        for va in (IDENT1, IDENT2):
            self.assertEqual(self.read(va, b'\t"QuestionOutcome" x'), ('ok', 2, 18))
            self.assertEqual(self.read(va, b'   '), ('err', ('peek_error', 5, 3), 3))
            self.assertEqual(self.read(va, b'"Quest\\ion"')[1], ('scan', 6))
            self.assertEqual(self.read(va, b' x')[1][0], 'fix_position')
            self.assertEqual(self.read(va, b' x')[1][1][:2], ('invalid_type', 1))
            got = self.read(va, b'"Questions"')
            self.assertEqual(got[1][1][:2], ('unknown_variant', b'Questions'))

    def test_mutated_name_byte_is_detected(self):
        # str visitor 0x25d3ce0: movabs $"Question"; make the 'Q' a 'q'.
        img = self.mutated_image(0x25d3ce2, b'q', expect=b'Q')
        self.assertEqual(self.visit(STR1, b'Question', image=img)[0], 'err')
        self.assertEqual(self.visit(STR1, b'question', image=img), ('ok', 0x109, None, False))

    def test_mutated_reader_rodata_name_is_detected(self):
        # 0x4596a8 holds "Question" for the 8-byte arm of both key readers.
        img = self.mutated_image(0x4596a8, b'K', expect=b'Q')
        got = self.read(KEY1, b'"Question":', image=img)
        self.assertEqual(got[0], 'err')
        self.assertNotEqual(got, self.recon(KEY1, b'"Question":'))

    def test_mutated_reader_code_is_detected(self):
        # 0x1dec10e: movq $0x6, (%rsp) is the ExpectedColon exit; make it 7.
        img = self.mutated_image(0x1dec112, b'\x07', expect=b'\x06')
        got = self.read(KEY1, b'"Question";', image=img)
        self.assertEqual(got, ('err', ('peek_error', 7, 10), 10))
        self.assertNotEqual(got, self.recon(KEY1, b'"Question";'))

    def test_mutated_whitespace_mask_is_detected(self):
        # 0x1debf70: movabs $0x100002600; clear the tab bit (bit 9).
        img = self.mutated_image(0x1debf73, b'\x24', expect=b'\x26')
        got = self.read(KEY1, b'\t"Question":', image=img)
        self.assertNotEqual(got, self.recon(KEY1, b'\t"Question":'))
        rows = codec.linear(img, KEY1, self.ends[KEY1])
        self.assertEqual([r for r in rows if r.op == 'movimm' and r.size == 8 and r.imm == 0x100002600], [])

    def test_unsupported_bytes_rejected(self):
        img = self.mutated_image(STR1, b'\x0f\x0b')  # ud2
        with self.assertRaises(codec.Reject):
            self.visit(STR1, b'Question', image=img)
        with self.assertRaises(codec.Reject):
            codec.decode(img, STR1)

    def test_unmodelled_call_rejected(self):
        with self.assertRaises(codec.Reject):
            self.visit(STR1, b'Questiox', stubs={})
        with self.assertRaises(codec.Reject):
            codec.run_reader(IMAGE, KEY1, {}, b'"Question":')

    def test_wrong_pool_argument_rejected(self):
        with self.assertRaises(codec.Reject):
            self.visit(STR1, b'Questiox', pool=0x648b648)

    def test_store_outside_scratch_rejected(self):
        m = codec.Machine(IMAGE, {})
        with self.assertRaises(codec.Reject):
            m.store(0x6432d68, 0, 1)

    def test_out_of_range_address_rejected(self):
        with self.assertRaises(codec.Reject):
            IMAGE.read(0xffff_ffff_0000, 1)

    def test_bss_is_not_readable(self):
        # .bss by name: .tbss is NOBITS too but shares its VA with file-backed TLS data
        bss = [s for s in codec.elf_index.sections(DATA) if s['type'] == 8 and s['name'] == '.bss']
        self.assertEqual(len(bss), 1)
        with self.assertRaises(codec.Reject):
            IMAGE.read(bss[0]['address'], 1)

    def test_name_pools_read_from_relocations(self):
        rows = self.result['variant_tables']
        self.assertEqual(len(rows), 9)
        self.assertEqual([r[7] for r in rows], [n.decode() for n in codec.NAMES] * 3)
        for kind, pool, index, slot, pos, va, length, text in rows:
            r_off, r_info, r_add = struct.unpack_from('<QQq', DATA, int(pos, 16))
            self.assertEqual((r_off, r_info & 0xffffffff, r_add), (int(slot, 16), 8, int(va, 16)))
            self.assertEqual(IMAGE.read(int(va, 16), length).decode(), text)

    def test_reader_literals_are_name_pieces(self):
        rows = self.result['reader_literals']
        self.assertEqual(len(rows), 20)
        for va, at, op, addr, hexraw, text in rows:
            self.assertEqual(IMAGE.read(int(addr, 16), len(hexraw) // 2).hex(), hexraw)
            self.assertTrue(any(text.encode() in n for n in codec.NAMES))

    def test_wrong_reconstructions_disagree(self):
        names = codec.NAMES
        self.assertEqual(codec.wrong_prefix(b'Questionx', names), 1)
        self.assertIsNone(codec.recon_classify(b'Questionx'))
        self.assertEqual(codec.wrong_casefold(b'QUESTION', names), 1)
        self.assertNotEqual(codec.wrong_swap(b'Question', names), codec.recon_classify(b'Question'))
        self.assertEqual(codec.wrong_length_only(b'xxxxxxxx', names), 1)
        self.assertNotEqual(codec.wrong_raw_error('bytes', 'tagged', b'\xff', names),
                            codec.recon_visitor('bytes', 'tagged', b'\xff'))
        good = self.recon(KEY1, b'\t"Question":')
        info = dict(codes=self.codes[KEY1], pool=codec.VARIANT_POOLS[0], expected=None)
        bad = codec.READER_NEGATIVES['no_tab_whitespace']('key', info)
        self.assertNotEqual(codec.recon_reader('key', b'\t"Question":', codec.VARIANT_POOLS[0], None,
                                               **dict(dict(codes=self.codes[KEY1]), **bad)), good)


# ---- exact-record tests (appended) ----


def _crafted_image(raw=b'\xc3' + b'\x00' * 63):
    img = codec.Image.__new__(codec.Image)
    img.data = bytes(raw)
    img.secs = [dict(name='.text', type=1, flags=6, address=0x1000, offset=0, size=len(raw))]
    img.rela = dict(name='.rela.dyn', type=4, flags=2, address=0x2000, offset=len(raw), size=0)
    img.cache = {}
    return img


_CODES = {'eof': 11, 'close': 22, 'other': 33, 'colon': 44}


class ExactRecordTests(unittest.TestCase):
    def test_words_classify_and_visitor_records_are_exact(self):
        self.assertEqual(codec.u64(-1), (1 << 64) - 1)  # exact-int wrap is machine semantics
        self.assertEqual(codec.sx(255, 8), -1)
        for fn in (lambda: codec.u64(True), lambda: codec.u64(1.0), lambda: codec.sx(1, True),
                   lambda: codec.sx(True, 8),
                   lambda: codec.recon_classify(bytearray(b'Question')),
                   lambda: codec.recon_classify('Question'),
                   lambda: codec.recon_classify(memoryview(b'Question')),
                   lambda: codec.recon_classify(b'Q', names='Question'),
                   lambda: codec.recon_classify(b'Question', names=[b'Question']),
                   lambda: codec.lossy('abc'), lambda: codec.lossy(bytearray(b'\xff')),
                   lambda: codec.recon_visitor('bogus', 'tagged', b'xx'),
                   lambda: codec.recon_visitor('str', 'bogus', b'Question'),
                   lambda: codec.recon_visitor(True, 'tagged', b'xx'),
                   lambda: codec.recon_visitor('str', 'result', b'xx', classify=lambda t, n: True),
                   lambda: codec.recon_visitor('str', 'tagged', b'xx', classify=lambda t, n: 5),
                   lambda: codec.recon_visitor('str', 'tagged', b'xx', classify=lambda t, n: -1),
                   lambda: codec.recon_visitor('bytes', 'tagged', bytearray(b'\xff')),
                   lambda: codec.wrong_prefix(bytearray(b'Questionx'), codec.NAMES),
                   lambda: codec.wrong_casefold('QUESTION', codec.NAMES),
                   lambda: codec.wrong_raw_error('bogus', 'tagged', b'xx', codec.NAMES),
                   lambda: codec.esc(None), lambda: codec.esc(bytearray(b'ab'))):
            with self.assertRaises(codec.Reject):
                fn()
        self.assertEqual(codec.recon_classify(b'QuestionOutcome'), 2)
        self.assertEqual(codec.recon_visitor('str', 'tagged', b'Question'), ('ok', 0x109, None, False))
        self.assertEqual(codec.recon_visitor('bytes', 'tagged', b'\xff'),
                         ('err', None, b'\xef\xbf\xbd', True))
        self.assertEqual(codec.lossy(b'abc'), (b'abc', False))

    def test_scan_and_reader_records_are_exact(self):
        pool = codec.VARIANT_POOLS[0]
        for fn in (lambda: codec.scan_string(b'ab"cd', True), lambda: codec.scan_string(b'ab"cd', -1),
                   lambda: codec.scan_string(b'ab"cd', 1.0), lambda: codec.scan_string('ab"cd', 0),
                   lambda: codec.scan_string(bytearray(b'ab"cd'), 0),
                   lambda: codec.recon_reader('bogus', b'"Question"x', pool, 7, _CODES),
                   lambda: codec.recon_reader(True, b'"Question":', pool, 7, _CODES),
                   lambda: codec.recon_reader('ident', bytearray(b'"Question"'), pool, 7, _CODES),
                   lambda: codec.recon_reader('ident', '"Question"', pool, 7, _CODES),
                   lambda: codec.recon_reader('ident', b'"Nope"', float(pool), 7, _CODES),
                   lambda: codec.recon_reader('ident', b'', pool, 7, {}),
                   lambda: codec.recon_reader('ident', b'', pool, 7, {'eof': 1.5}),
                   lambda: codec.recon_reader('key', b'', pool, 7, {'eof': 1}),
                   lambda: codec.recon_reader('ident', b'x', pool, 1.5, _CODES),
                   lambda: codec.recon_reader('ident', b'"Question"', pool, 7, _CODES,
                                               classify=lambda t: True),
                   lambda: codec.recon_reader('ident', b'"Question"', pool, 7, _CODES,
                                               classify=lambda t: 9),
                   lambda: codec.recon_reader('key', b'"Question":', pool, 7, _CODES, colon=':'),
                   lambda: codec.recon_reader('key', b'"Question":', pool, 7, _CODES, colon=b'::'),
                   lambda: codec.recon_reader('ident', b'"Question"', pool, 7, _CODES, fix_scan=1),
                   lambda: codec.err_kind(('bogus',)), lambda: codec.err_kind(1.5),
                   lambda: codec.show_reader(('bogus', 1, 2)),
                   lambda: codec.show_reader(('ok', True, 2))):
            with self.assertRaises(codec.Reject):
                fn()
        self.assertEqual(codec.scan_string(b'ab"cd', 0), ('ok', 0, 2))
        self.assertEqual(codec.recon_reader('ident', b'"Question"', pool, 7, _CODES), ('ok', 1, 10))
        self.assertEqual(codec.recon_reader('key', b' "QuestionOutcome" :', pool, None, _CODES), ('ok', 2, 20))
        self.assertEqual(codec.show_reader(('ok', 1, 10)), 'ok:1@10')
        self.assertEqual(codec.err_kind(('fix_position', ('scan', 3))), 'fix_position>scan')

    def test_reader_errors_and_stub_records_are_exact(self):
        errors = codec.ReaderErrors()
        for fn in (lambda: errors.new(1.5), lambda: errors.new(('scan', True)),
                   lambda: errors.new(('peek_error', 1.5, 0)),
                   lambda: errors.new(('unknown_variant', 'x', 1, 3)),
                   lambda: errors.name(1.5), lambda: errors.name(True),
                   lambda: codec.reader_stubs({0x1000: 'bogus'}, codec.ReaderErrors()),
                   lambda: codec.reader_stubs('x', codec.ReaderErrors()),
                   lambda: codec.reader_stubs({}, object())):
            with self.assertRaises(codec.Reject):
                fn()
        self.assertEqual(errors.rows, [])
        value = errors.new(('scan', 3))
        self.assertEqual(errors.name(value), ('scan', 3))
        m = codec.Machine(_crafted_image(), {})
        for fn in (lambda: codec.free_stub(m, ()), lambda: codec.unknown_ptr_stub(m, ()),
                   lambda: codec.lossy_stub(m, ()),
                   lambda: codec.lossy_stub(m, (0x20000000, 0x10000000, 1.5, 0, 0)),
                   lambda: codec.unknown_fill_stub(m, (1.5, 0, 0, 0, 0)),
                   lambda: codec.unknown_fill_stub(m, (0x7ffffff0, 0, 0, 0, 0))):
            with self.assertRaises(codec.Reject):
                fn()
        self.assertEqual(codec.free_stub(m, (0, 0, 0, 0, 0)), 0)
        self.assertEqual(codec.unknown_ptr_stub(m, (0, 0, 0, 0, 0)), codec.ERR_SENTINEL)

    def test_machine_cache_and_insn_records_are_exact(self):
        m = codec.Machine(_crafted_image(), {})
        for fn in (lambda: m.store(0x20000000, -1, 1), lambda: m.store(0x20000000, 256, 1),
                   lambda: m.store(0x20000000, 0x112233, 3), lambda: m.load(0x20000000, 0),
                   lambda: m.load(0x20000000, True), lambda: m.get(('reg', True), 2),
                   lambda: m.get(('bogus',), 8), lambda: m.put(('reg', 1), 1.5, 8),
                   lambda: m.setflags(0, 8, of=1), lambda: m.setflags(0, 3),
                   lambda: m.xget(('bogus',)), lambda: m.ea(('reg', 1)),
                   lambda: m.run(0x1000, limit=True), lambda: m.run(4096.0, limit=5),
                   lambda: codec.Insn(op='ret', bogus=1),
                   lambda: codec.decode(_crafted_image(), 4096.0),
                   lambda: codec.linear(_crafted_image(), 0x1010, 0x1000)):
            with self.assertRaises(codec.Reject):
                fn()
        img = _crafted_image()
        ins = codec.decode(img, 0x1000)
        self.assertEqual(ins.op, 'ret')
        img.cache[0x1000] = codec.Insn(va=0x1000, length=1, raw=b'\x90', op='ret', w=False, size=8)
        with self.assertRaises(codec.Reject):
            codec.decode(img, 0x1000)
        img2 = _crafted_image(b'\xe8\x00\x00\x00\x00\xc3' + b'\x00' * 58)
        bad = codec.Machine(img2, {0x1005: lambda mm, a: 1.5})
        with self.assertRaises(codec.Reject):
            bad.run(0x1000, limit=10)
        self.assertEqual(bad.calls, [])
        m.store(0x20000000, 0x41, 1)
        self.assertEqual(m.load(0x20000000, 1), 0x41)

    def test_driver_and_render_records_are_exact(self):
        pool = codec.VARIANT_POOLS[0]
        ret = lambda: _crafted_image(b'\x48\x89\xf8\xc3' + b'\x00' * 60)
        flag0 = lambda: _crafted_image(b'\x48\x89\xf8\xc6\x07\x00\xc3' + b'\x00' * 58)
        for fn in (lambda: codec.run_reader(ret(), 0x1000, {}, '"Question"'),
                   lambda: codec.run_reader(ret(), 0x1000, {}, bytearray(b'"Question"')),
                   lambda: codec.run_reader(ret(), 4096.0, {}, b'"Question"'),
                   lambda: codec.run_reader(ret(), 0x1000, {0x1000: 'bogus'}, b'"Question"'),
                   lambda: codec.run_visitor(ret(), 0x1000, 'str', 'tagged', 'outcome_kind', {}, {},
                                             'Question', pool),
                   lambda: codec.run_visitor(ret(), 0x1000, 'str', 'tagged', 'outcome_kind', {}, {},
                                             bytearray(b'Question'), pool),
                   lambda: codec.run_visitor(ret(), 0x1000, 'bogus', 'tagged', 'outcome_kind', {}, {},
                                             b'Question', pool),
                   lambda: codec.run_visitor(ret(), 0x1000, 'str', 'bogus', 'outcome_kind', {}, {},
                                             b'Question', pool),
                   lambda: codec.run_visitor(ret(), 0x1000, 'str', 'tagged', 'bogus', {}, {},
                                             b'Question', pool),
                   lambda: codec.run_visitor(ret(), 0x1000, 'str', 'tagged', 'outcome_kind', {}, {},
                                             b'Question', float(pool)),
                   lambda: codec.run_visitor(ret(), 0x1000, 'str', 'tagged', 'outcome_kind', {}, {},
                                             b'x' * 60, pool),
                   lambda: codec.run_visitor(ret(), 0x1000, 'str', 'tagged', 'outcome_kind', {}, {},
                                             b'Question', pool),
                   lambda: codec.run_visitor(flag0(), 0x1000, 'str', 'result', 'outcome_kind', {}, {},
                                             b'Question', pool),
                   lambda: codec.build('x'), lambda: codec.build(bytearray(b'x')),
                   lambda: codec.tsv(('a',), [(True,)]), lambda: codec.tsv(('a',), [(1.5,)]),
                   lambda: codec.render({}), lambda: codec.render({'functions': []})):
            with self.assertRaises(codec.Reject):
                fn()
        tag1 = _crafted_image(b'\x48\x89\xf8\x66\xc7\x07\x09\x01\xc3' + b'\x00' * 56)
        self.assertEqual(
            codec.run_visitor(tag1, 0x1000, 'str', 'tagged', 'outcome_kind', {}, {}, b'Question', pool)[0],
            ('ok', 0x109, None, False))
        self.assertEqual(codec.tsv(('a', 'b'), [(1, 'x')]), 'a\tb\n1\tx\n')

if __name__ == '__main__':
    unittest.main()
