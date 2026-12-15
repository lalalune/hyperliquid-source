import hashlib
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import hip3_disabled_state_codec_115 as codec  # noqa: E402

PACKET = ROOT / 'research/work-items/RE-007-hip3-disabled-state-codec-115'
DATA = codec.TARGET.read_bytes()
IMAGE = codec.Image(DATA)
STUB_FOR_ROLE = {'lossy': codec.lossy_stub, 'free': codec.free_stub,
                 'unknown_variant_tagged': codec.unknown_fill_stub,
                 'unknown_variant_result': codec.unknown_ptr_stub}

STR1, RESULT1, BYTES1 = 0x2b955c0, 0x2b954f0, 0x2b95310
WRITER1, RECORD1 = 0x2bc4310, 0x2bc06a0


def file_offset(va):
    s = IMAGE.section_of(va)
    return s['offset'] + va - s['address']


def visitor(va):
    for row in codec.VISITORS:
        if row[0] == va:
            return row
    raise KeyError(va)


class Hip3DisabledStateCodec115(unittest.TestCase):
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

    def write(self, va, tag, cap, prefix, image=IMAGE):
        rows = codec.linear(image, va, self.ends[va])
        roles = {}
        for k, r in enumerate(rows):
            if r.op == 'call':
                prev = rows[max(0, k - 5):k]
                roles[r.target] = 'reserve' if any(x.op == 'movimm' and x.reg == 8 for x in prev) else 'escape_str'
        return codec.run_writer(image, va, roles, tag, cap, prefix)[0]

    def record(self, va, flag, tag, n, m, fail_at, image=IMAGE):
        rows = codec.linear(image, va, self.ends[va])
        roles = codec.bind_record_roles(image, rows, va)
        return codec.run_record(image, va, roles, flag, tag, n, m, fail_at)[0]

    def test_digest(self):
        self.assertEqual(hashlib.sha256(DATA).hexdigest(), codec.SHA115)

    def test_reconstruction_matches_every_case(self):
        s = self.result['summary']
        self.assertTrue(s['reconstruction_matches_all'])
        self.assertEqual((s['visitor_matches'], s['visitor_cases']), (15224, 15224))
        self.assertEqual((s['writer_matches'], s['writer_cases']), (3567, 3567))
        self.assertEqual((s['record_matches'], s['record_cases']), (1260, 1260))
        self.assertEqual(s['visitor_inputs'], 1903)
        self.assertEqual(s['accepted_inputs'], 4)
        self.assertEqual(s['functions'], 14)
        self.assertEqual(s['record_error_cases'], 1116)
        self.assertEqual(sorted(k for k, v in s['callees'].items() if v == 'record_str'),
                         ['0x25e8750', '0x41c6110', '0x57cf860'])
        self.assertEqual(sorted(k for k, v in s['callees'].items() if v == 'writer_escape_str'),
                         ['0x25bf330', '0x46708b0', '0x50a3510'])

    def test_every_negative_control_is_caught(self):
        self.assertTrue(self.result['summary']['all_negative_controls_caught'])
        self.assertEqual(len(self.result['negatives']), 17)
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
        for va, fam, kind, form, _ in codec.VISITORS:
            for tag, name in enumerate(codec.NAMES):
                want = tag if form == 'result' else 9 | tag << 8
                self.assertEqual(self.visit(va, name), ('ok', want, None, False))
            for bad in (b'na', b'NA', b'M', b'mm', b'UserDisable', b'UserDisabledx', b'userDisabled',
                        b'ValidatorDisablet', b'ValidatorDisabled\x00', b'', b'N'):
                self.assertEqual(self.visit(va, bad), ('err', None, bad, False))

    def test_bytes_visitor_reports_lossy_text_and_frees_it(self):
        bad = b'User\xffisabled'
        self.assertEqual(self.visit(BYTES1, bad), ('err', None, b'User\xef\xbf\xbdisabled', True))
        self.assertEqual(self.visit(STR1, bad), ('err', None, bad, False))

    def test_length_jump_tables_cover_lengths_1_to_17(self):
        rows = [r for r in self.result['jump_tables'] if r[1] == 'visitor_length']
        self.assertEqual(len(rows), 17 * len(codec.VISITORS))
        for va, _, _, _, _ in codec.VISITORS:
            mine = [r for r in rows if r[0] == '0x%x' % va]
            self.assertEqual([r[3] for r in mine], list(range(1, 18)))
            # the four name lengths go to four distinct arms; every other
            # length shares one unknown-variant target
            named = {r[3]: r[4] for r in mine if r[5] != '-'}
            other = {r[4] for r in mine if r[5] == '-'}
            self.assertEqual(sorted(named), [1, 2, 12, 17])
            self.assertEqual(len(set(named.values())), 4)
            self.assertEqual(len(other), 1)
            self.assertNotIn(other.pop(), named.values())

    def test_known_writer_outputs(self):
        for va, _ in codec.WRITERS:
            for tag, name in enumerate(codec.NAMES):
                got = self.write(va, tag, 0, b'')
                self.assertEqual(got[0], b'"' + name + b'"')
                self.assertEqual(got[1][0], ('reserve', 0))
                self.assertEqual(got, codec.recon_writer(tag, 0, b''))
                roomy = self.write(va, tag, 64, b'xy')
                self.assertEqual(roomy, (b'xy"' + name + b'"', (('escape', name),), 64))

    def test_known_record_outputs(self):
        for va, _ in codec.RECORDS:
            ok, log = self.record(va, 1, 2, 5, 1, None)
            self.assertEqual(ok, (codec.OK_NICHE,))
            self.assertEqual(log, (('header_flag_nonzero', 5),
                                   ('str', b'last_settlement_time'), ('time', 8),
                                   ('str', b'deploy_time'), ('time', 0x14),
                                   ('str', b'n_reserve_deployments_used'), ('u64', 5),
                                   ('str', b'disabled_state'), ('str', b'ValidatorDisabled'),
                                   ('str', b'm'), ('u8', 1)))
            self.assertEqual(self.record(va, 0, 1, 0, 0, None)[1],
                             (('header_flag_zero', 5), ('time', 8), ('time', 0x14), ('u64', 0),
                              ('str', b'UserDisabled'), ('u8', 0)))
            # flag 2: map-side header, but only the disabled_state key
            self.assertEqual(self.record(va, 2, 3, 0, 0, None)[1],
                             (('header_flag_nonzero', 5), ('time', 8), ('time', 0x14), ('u64', 0),
                              ('str', b'disabled_state'), ('str', b'm'), ('u8', 0)))
            e = codec.record_err(3)
            self.assertEqual(self.record(va, 1, 0, 0, 0, 3)[0], (codec.ERR_NICHE, e[0], e[1]))
            e = codec.record_err(2)
            self.assertEqual(self.record(va, 1, 0, 0, 0, 2)[0], e)

    def test_mutated_name_byte_is_detected(self):
        # str visitor 0x2b955ee: movabs $"UserDisa"; make the 'U' a 'u'.
        img = self.mutated_image(0x2b955f0, b'u', expect=b'U')
        self.assertEqual(self.visit(STR1, b'UserDisabled', image=img)[0], 'err')
        self.assertEqual(self.visit(STR1, b'userDisabled', image=img), ('ok', 0x109, None, False))

    def test_mutated_writer_jump_table_is_detected(self):
        # writer 0x2bc4310 tag table 0x60924c: swap the UserDisabled and
        # ValidatorDisabled entries.
        raw = IMAGE.read(0x60924c, 16)
        swapped = raw[:4] + raw[8:12] + raw[4:8] + raw[12:]
        img = self.mutated_image(0x60924c, swapped, expect=raw)
        got = self.write(WRITER1, 1, 64, b'', image=img)
        self.assertEqual(got[0], b'"ValidatorDisabled"')
        self.assertNotEqual(got, codec.recon_writer(1, 64, b''))

    def test_mutated_record_flag_compare_is_detected(self):
        # 0x2bc07ed: cmpb $0x0, 0xb(%r14) gates the disabled_state key; make it $0x1.
        # With `je` kept, the key is now skipped exactly when the flag is 1.
        img = self.mutated_image(0x2bc07f1, b'\x01', expect=b'\x00')
        got = self.record(RECORD1, 1, 0, 0, 0, None, image=img)
        self.assertNotIn(('str', b'disabled_state'), got[1])
        self.assertNotEqual(got, codec.recon_record(1, 0, 0, 0, None))
        self.assertEqual(self.record(RECORD1, 1, 0, 0, 0, None), codec.recon_record(1, 0, 0, 0, None))

    def test_mutated_record_field_count_is_detected(self):
        # 0x2bc06cd: mov $0x5, %edx before the flag-nonzero header; make it 6.
        img = self.mutated_image(0x2bc06ce, b'\x06', expect=b'\x05')
        rows = codec.linear(img, RECORD1, self.ends[RECORD1])
        with self.assertRaises(codec.Reject):
            codec.bind_record_roles(img, rows, RECORD1)
        roles = codec.bind_record_roles(IMAGE, codec.linear(IMAGE, RECORD1, self.ends[RECORD1]), RECORD1)
        got = codec.run_record(img, RECORD1, roles, 1, 0, 0, 0, None)[0]
        self.assertEqual(got[1][0], ('header_flag_nonzero', 6))
        self.assertNotEqual(got, codec.recon_record(1, 0, 0, 0, None))

    def test_unsupported_bytes_rejected(self):
        img = self.mutated_image(STR1, b'\x0f\x0b')  # ud2
        with self.assertRaises(codec.Reject):
            self.visit(STR1, b'Na', image=img)
        with self.assertRaises(codec.Reject):
            codec.decode(img, STR1)

    def test_unmodelled_call_rejected(self):
        with self.assertRaises(codec.Reject):
            self.visit(STR1, b'Nx', stubs={})
        with self.assertRaises(codec.Reject):
            codec.run_record(IMAGE, RECORD1, {}, 1, 0, 0, 0, None)

    def test_wrong_pool_argument_rejected(self):
        with self.assertRaises(codec.Reject):
            self.visit(STR1, b'Nx', pool=0x648a5b8)

    def test_store_outside_scratch_rejected(self):
        m = codec.Machine(IMAGE, {})
        with self.assertRaises(codec.Reject):
            m.store(0x644cbe8, 0, 1)

    def test_out_of_range_address_rejected(self):
        with self.assertRaises(codec.Reject):
            IMAGE.read(0xffff_ffff_0000, 1)

    def test_bss_is_not_readable(self):
        bss = [s for s in codec.elf_index.sections(DATA) if s['type'] == 8 and s['name'] == '.bss']
        self.assertEqual(len(bss), 1)
        with self.assertRaises(codec.Reject):
            IMAGE.read(bss[0]['address'], 1)

    def test_name_pools_read_from_relocations(self):
        rows = self.result['variant_tables']
        self.assertEqual(len(rows), 12)
        self.assertEqual([r[7] for r in rows], [n.decode() for n in codec.NAMES] * 3)
        for kind, pool, index, slot, pos, va, length, text in rows:
            r_off, r_info, r_add = struct.unpack_from('<QQq', DATA, int(pos, 16))
            self.assertEqual((r_off, r_info & 0xffffffff, r_add), (int(slot, 16), 8, int(va, 16)))
            self.assertEqual(IMAGE.read(int(va, 16), length).decode(), text)

    def test_record_keys_read_from_bytes(self):
        rows = self.result['record_keys']
        for va, _ in codec.RECORDS:
            mine = [r[6] for r in rows if r[0] == '0x%x' % va]
            self.assertEqual([k for k in mine if k.encode() not in codec.NAMES[:3]],
                             [k.decode() for k in codec.REC_KEYS])

    def test_wrong_reconstructions_disagree(self):
        names = codec.NAMES
        self.assertEqual(codec.wrong_prefix(b'Nax', names), 0)
        self.assertIsNone(codec.recon_classify(b'Nax'))
        self.assertEqual(codec.wrong_casefold(b'NA', names), 0)
        self.assertNotEqual(codec.wrong_swap(b'Na', names), codec.recon_classify(b'Na'))
        self.assertEqual(codec.wrong_length_only(b'xx', names), 0)
        good = codec.recon_writer(1, 64, b'')
        for kw in codec.WRITER_NEGATIVES.values():
            if 'grow_when_free' not in kw:
                self.assertNotEqual(codec.recon_writer(1, 64, b'', **kw), good)
        self.assertNotEqual(codec.recon_record(2, 0, 0, 0, None, enum_key_rule='one'),
                            codec.recon_record(2, 0, 0, 0, None))



# ---- exact-record tests (appended) ----

class _FakeImage:
    def __init__(self, raw=b'\xc3' + b'\x00' * 15):
        self.cache = {}
        self.raw = raw

    def read(self, va, n):
        off = int(va) - 0x1000 if isinstance(va, int) else 0
        chunk = self.raw[off:off + n] if off >= 0 else b''
        return chunk + b'\x00' * max(0, n - len(chunk))


class ExactRecordTests(unittest.TestCase):
    def test_exact_words_and_names_refused(self):
        for bad in (True, 1.0, '1', None):
            with self.assertRaises(codec.Reject):
                codec.u64(bad)
        self.assertEqual(codec.u64(-1), codec.MASK)
        self.assertEqual(codec.u64(2 ** 64), 0)
        for fn in (lambda: codec.sx(1, True), lambda: codec.sx(True, 8),
                   lambda: codec.sx(1, 3), lambda: codec.sx(1, 1.0)):
            with self.assertRaises(codec.Reject):
                fn()
        self.assertEqual(codec.sx(0xff, 8), -1)
        for bad in (bytearray(b'Na'), 'Na', [78, 97], None, 0):
            with self.assertRaises(codec.Reject):
                codec.recon_classify(bad)
        for names in (b'Na', (b'Na', b'Na'), [b'Na'], (b'',), ('Na',), ()):
            with self.assertRaises(codec.Reject):
                codec.recon_classify(b'Na', names=names)
        self.assertEqual(codec.recon_classify(b'Na'), 0)
        self.assertIsNone(codec.recon_classify(b'na'))
        for bad in (bytearray(b'Na'), 'Na', None):
            with self.assertRaises(codec.Reject):
                codec.lossy(bad)
            with self.assertRaises(codec.Reject):
                codec.esc(bad)
        self.assertEqual(codec.lossy(b'Na'), (b'Na', False))
        self.assertEqual(codec.esc(b''), '-')
        self.assertEqual(codec.esc(b'Na'), '4e61')

    def test_exact_visitor_records_refused(self):
        for fn in (lambda: codec.recon_visitor('str', 'result', bytearray(b'Na')),
                   lambda: codec.recon_visitor('bogus', 'result', b'xx'),
                   lambda: codec.recon_visitor('str', 'bogus', b'Na'),
                   lambda: codec.recon_visitor('str', 'tagged', b'xx', classify=lambda t, n: True),
                   lambda: codec.recon_visitor('str', 'tagged', b'xx', classify=lambda t, n: 4),
                   lambda: codec.recon_visitor('str', 'result', b'xx', classify=lambda t, n: -1),
                   lambda: codec.recon_visitor('str', 'tagged', b'xx', classify=lambda t, n: 1.0),
                   lambda: codec.recon_visitor('str', 'result', b'xx', classify=lambda t, n: 'x'),
                   lambda: codec.wrong_prefix(bytearray(b'Nax'), codec.NAMES),
                   lambda: codec.wrong_casefold('NA', codec.NAMES),
                   lambda: codec.wrong_raw_error('bogus', 'result', b'xx', codec.NAMES),
                   lambda: codec.wrong_length_only(b'xx', [b'Na'])):
            with self.assertRaises(codec.Reject):
                fn()
        self.assertEqual(codec.recon_visitor('str', 'result', b'Na'), ('ok', 0, None, False))
        self.assertEqual(codec.recon_visitor('str', 'tagged', b'm'), ('ok', 0x309, None, False))
        self.assertEqual(codec.recon_visitor('bytes', 'tagged', b'User\xffisabled'),
                         ('err', None, b'User\xef\xbf\xbdisabled', True))

    def test_exact_writer_records_refused_before_writes(self):
        for fn in (lambda: codec.recon_writer(True, 64, b''),
                   lambda: codec.recon_writer(-1, 64, b''),
                   lambda: codec.recon_writer(4, 64, b''),
                   lambda: codec.recon_writer(1.0, 64, b''),
                   lambda: codec.recon_writer(0, -1, b''),
                   lambda: codec.recon_writer(0, 1.0, b''),
                   lambda: codec.recon_writer(0, True, b'12345'),
                   lambda: codec.recon_writer(0, 2, b'12345'),
                   lambda: codec.recon_writer(0, 64, [65, 66]),
                   lambda: codec.recon_writer(0, 64, bytearray(b'xy')),
                   lambda: codec.recon_writer(0, 64, 'xy'),
                   lambda: codec.recon_writer(0, 64, b'', quote=b'xx'),
                   lambda: codec.recon_writer(0, 64, b'', quote=b''),
                   lambda: codec.recon_writer(0, 64, b'', close=1),
                   lambda: codec.recon_writer(0, 64, b'', grow_when_free=1.0),
                   lambda: codec.recon_writer(3, 64, b'', names=(b'Na',)),
                   lambda: codec.recon_writer(0, 64, b'', names=('Na',)),
                   lambda: codec.grow_cap(-1, 0, 1),
                   lambda: codec.grow_cap(8, 0, 0),
                   lambda: codec.grow_cap(2, 9, 1),
                   lambda: codec.grow_cap(1.0, 0, 1),
                   lambda: codec.show_writer((b'x', (('bogus', 1),), 8)),
                   lambda: codec.show_writer(('x', (), 8))):
            with self.assertRaises(codec.Reject):
                fn()
        self.assertEqual(codec.recon_writer(1, 64, b''),
                         (b'"UserDisabled"', (('escape', b'UserDisabled'),), 64))
        self.assertEqual(codec.grow_cap(0, 0, 1), 8)
        m = codec.Machine(_FakeImage(), {})
        for cap, prefix in ((-1, b''), (True, b'12345'), (2, b'12345'),
                            (64, [65, 66]), (64, 'x')):
            with self.assertRaises(codec.Reject):
                codec.VecModel(m, cap, prefix)
            self.assertEqual(m.mem, {})
        vec = codec.VecModel(m, 4, b'ab')
        self.assertEqual(vec.content(), b'ab')
        vec.grow(10)
        self.assertEqual(vec.state()[0], 12)
        self.assertEqual(vec.content(), b'ab')
        with self.assertRaises(codec.Reject):
            vec.grow(True)

    def test_exact_record_records_refused(self):
        for fn in (lambda: codec.recon_record(True, 0, 0, 0, None),
                   lambda: codec.recon_record(1.0, 0, 0, 0, None),
                   lambda: codec.recon_record(256, 0, 0, 0, None),
                   lambda: codec.recon_record(-1, 0, 0, 0, None),
                   lambda: codec.recon_record(1, True, 0, 0, None),
                   lambda: codec.recon_record(1, -1, 0, 0, None),
                   lambda: codec.recon_record(1, 4, 0, 0, None),
                   lambda: codec.recon_record(1, 1.0, 0, 0, None),
                   lambda: codec.recon_record(1, 0, True, 0, None),
                   lambda: codec.recon_record(1, 0, 2 ** 64, 0, None),
                   lambda: codec.recon_record(1, 0, -1, 0, None),
                   lambda: codec.recon_record(1, 0, 0, 256, None),
                   lambda: codec.recon_record(1, 0, 0, -1, None),
                   lambda: codec.recon_record(1, 0, 0, True, None),
                   lambda: codec.recon_record(1, 0, 0, 0, True),
                   lambda: codec.recon_record(1, 0, 0, 0, 1.0),
                   lambda: codec.recon_record(1, 0, 0, 0, -1),
                   lambda: codec.recon_record(1, 0, 0, 0, None, keys=codec.REC_KEYS[:2]),
                   lambda: codec.recon_record(1, 0, 0, 0, None, keys=('a',) + codec.REC_KEYS[1:]),
                   lambda: codec.recon_record(1, 0, 0, 0, None, keys=(b'',) + codec.REC_KEYS[1:]),
                   lambda: codec.recon_record(2, 0, 0, 0, None, enum_key_rule='bogus'),
                   lambda: codec.recon_record(2, 0, 0, 0, None, header_rule='bogus'),
                   lambda: codec.recon_record(1, 0, 0, 0, None,
                                               field_order=('bogus', 'time20', 'u64', 'enum', 'u8')),
                   lambda: codec.recon_record(1, 0, 0, 0, None, field_order=('u64',)),
                   lambda: codec.recon_record(1, 0, 0, 0, None,
                                               field_order=('u64', 'u64', 'u64', 'enum', 'u8')),
                   lambda: codec.record_err(True),
                   lambda: codec.record_err(-1),
                   lambda: codec.record_err(1.0),
                   lambda: codec.show_record(((True,), ())),
                   lambda: codec.show_record(((codec.OK_NICHE,), (('bogus', 1),)))):
            with self.assertRaises(codec.Reject):
                fn()
        ok, log = codec.recon_record(2, 3, 0, 0, None)
        self.assertEqual(ok, (codec.OK_NICHE,))
        self.assertIn(('str', b'disabled_state'), log)
        self.assertIn(('str', b'm'), log)
        self.assertEqual(codec.record_err(0), (0x1011, 0xe0, 0xf0))

    def test_exact_machine_records_refused(self):
        m = codec.Machine(_FakeImage(), {})
        m.store(0x1000_0000, 0x1122334455667788, 8)
        self.assertEqual(m.load(0x1000_0000, 8), 0x1122334455667788)
        for fn in (lambda: m.store(0x1000_0000, -1, 8),
                   lambda: m.store(0x1000_0000, 256, 1),
                   lambda: m.store(0x1000_0000, 1, 3),
                   lambda: m.store(0x1000_0000, 1.0, 8),
                   lambda: m.load(0x1000_0000, 0),
                   lambda: m.load(0x1000_0000, True),
                   lambda: m.load(1.0, 8),
                   lambda: m.get(('reg', True), 8),
                   lambda: m.get(('bogus',), 8),
                   lambda: m.get(('reg', 0), 3),
                   lambda: m.put(('reg', 0), 2.0, 8),
                   lambda: m.put(('reg', 0), 1, 3),
                   lambda: m.put(('mem', 0, None, True, 0, False), 1, 8),
                   lambda: m.setflags(0, 3),
                   lambda: m.setflags(0, 8, cf=1),
                   lambda: m.setflags(0, 8, of=1),
                   lambda: m.ea(('mem', 0, None, True, 0, False)),
                   lambda: m.run(0x1000, limit=True),
                   lambda: m.run(1.0),
                   lambda: m.run(0x1000, limit=0),
                   lambda: codec.linear(_FakeImage(), 1.0, 5),
                   lambda: codec.linear(_FakeImage(), 10, 5)):
            with self.assertRaises(codec.Reject):
                fn()
        self.assertEqual(m.load(0x1000_0000, 8), 0x1122334455667788)
        with self.assertRaises(codec.Reject):
            codec.Insn(va=1, length=1, raw=b'\xc3', op='ret', bogus=5)
        with self.assertRaises(codec.Reject):
            codec.Insn(va=1, length=1, raw=b'\xc3', op='ret', w=False, size=3)
        with self.assertRaises(codec.Reject):
            codec.Insn(va=1, length=2, raw=b'\xc3', op='ret', w=False, size=4)
        with self.assertRaises(codec.Reject):
            codec.Insn(va=1, length=1, raw=b'\xc3', op='nop', w=False, size=4)
        img = _FakeImage()
        self.assertEqual(codec.decode(img, 0x1000).op, 'ret')
        for fn in (lambda: codec.decode(_FakeImage(), True),
                   lambda: codec.decode(_FakeImage(), 1.0),
                   lambda: codec.decode(_FakeImage(b'\x66' * 16), 0x1000)):
            with self.assertRaises(codec.Reject):
                fn()
        bad = _FakeImage()
        bad.cache[0x1000] = 'bogus'
        with self.assertRaises(codec.Reject):
            codec.decode(bad, 0x1000)
        bad2 = _FakeImage()
        bad2.cache[0x1000] = codec.Insn(va=0x2000, length=1, raw=b'\xc3', op='ret',
                                         w=False, size=4)
        with self.assertRaises(codec.Reject):
            codec.decode(bad2, 0x1000)
        # push validates its stack slot before decrementing rsp
        push_img = _FakeImage(b'\x48\xbc\x00\x00\x00\x10\x00\x00\x00\x00\x50\xc3'
                              + b'\x00' * 4)
        pm = codec.Machine(push_img, {})
        with self.assertRaises(codec.Reject):
            pm.run(0x1000)
        self.assertEqual(pm.regs[4], 0x1000_0000)
        # stub returns are gated before they are credited
        call_img = _FakeImage(b'\xe8\x00\x00\x00\x00\xc3' + b'\x00' * 10)
        for res in (1.5, True, (1, 2, 3), 'x', -1, 2 ** 64):
            sm = codec.Machine(call_img, {0x1005: lambda mm, a, r=res: r})
            with self.assertRaises(codec.Reject):
                sm.run(0x1000)
        sm = codec.Machine(call_img, {0x1005: lambda mm, a: 7})
        sm.run(0x1000)
        self.assertEqual(sm.regs[0], 7)

    def test_exact_runner_and_stub_records_refused_before_stores(self):
        img = _FakeImage()
        for fn in (lambda: codec.run_writer(img, 0x1000, {}, 256, 64, b''),
                   lambda: codec.run_writer(img, 0x1000, {}, 0, -1, b''),
                   lambda: codec.run_writer(img, 0x1000, {}, 0, 64, [65]),
                   lambda: codec.run_writer(img, 0x1000, {1: 'bogus'}, 0, 64, b''),
                   lambda: codec.run_writer(img, 1.0, {}, 0, 64, b''),
                   lambda: codec.run_visitor(img, 0x1000, 'str', 'result',
                                             'disabled_state', {}, {}, [78, 97],
                                             codec.VARIANT_POOLS[0]),
                   lambda: codec.run_visitor(img, 0x1000, 'str', 'result',
                                             'disabled_state', {}, {}, 'Na',
                                             codec.VARIANT_POOLS[0]),
                   lambda: codec.run_visitor(img, 0x1000, 'str', 'result', 'bogus',
                                             {}, {}, b'Na', codec.VARIANT_POOLS[0]),
                   lambda: codec.run_visitor(img, 0x1000, 'bogus', 'result',
                                             'disabled_state', {}, {}, b'Na',
                                             codec.VARIANT_POOLS[0]),
                   lambda: codec.run_visitor(img, 0x1000, 'str', 'result',
                                             'disabled_state', {}, {}, b'Na', 123),
                   lambda: codec.run_visitor(img, 0x1000, 'str', 'result',
                                             'disabled_state', {}, {}, b'Na', True),
                   lambda: codec.run_record(img, 0x1000, {}, 256, 0, 0, 0, None),
                   lambda: codec.run_record(img, 0x1000, {}, 1, 4, 0, 0, None),
                   lambda: codec.run_record(img, 0x1000, {}, 1, 0, 2 ** 64, 0, None),
                   lambda: codec.run_record(img, 0x1000, {}, 1, 0, 0, 0, True),
                   lambda: codec.run_record(img, 0x1000, {1: 'bogus'}, 1, 0, 0, 0, None),
                   lambda: codec.record_stubs({1: 'str'}, True, []),
                   lambda: codec.record_stubs({1: 'bogus'}, None, []),
                   lambda: codec.record_stubs({1: 'str'}, None, ()),
                   lambda: codec.writer_stubs({1: 'bogus'}, object(), []),
                   lambda: codec.bind_record_roles(img, [], 1.0),
                   lambda: codec.bind_record_roles(img, ['bogus'], 0x1000),
                   lambda: codec.build('x'),
                   lambda: codec.build(None),
                   lambda: codec.tsv(('a',), [(True,)]),
                   lambda: codec.tsv(('a',), [(1.5,)]),
                   lambda: codec.render({})):
            with self.assertRaises(codec.Reject):
                fn()
        m = codec.Machine(_FakeImage(), {})
        vec = codec.VecModel(m, 64, b'ab')
        events = []
        stubs = codec.writer_stubs({7: 'reserve'}, vec, events)
        with self.assertRaises(codec.Reject):
            stubs[7](m, (codec.VEC, 2, True, 1, 1))
        self.assertEqual(events, [])
        for fn in (lambda: codec.lossy_stub(m, (0x2000_0000, 0x1000_0000, True, 0, 0)),
                   lambda: codec.lossy_stub(m, (0x2000_0000, 0x1000_0000, -1, 0, 0)),
                   lambda: codec.free_stub(m, ()),
                   lambda: codec.unknown_ptr_stub(m, ()),
                   lambda: codec.unknown_fill_stub(m, (0x7fff_fff8, 0, 0, 0, 0))):
            before = dict(m.mem)
            with self.assertRaises(codec.Reject):
                fn()
            self.assertEqual(m.mem, before)
        # capture image records read exactly
        im = object.__new__(codec.Image)
        im.data = bytearray(b'\x00' * 64)
        im.secs = [dict(name='.text', type=1, flags=0, address=0x1000, offset=0, size=64)]
        im.rela = dict(name='.rela.dyn', type=4, flags=0, address=0, offset=0, size=24)
        im.cache = {}
        with self.assertRaises(codec.Reject):
            im.read(0x1000, 1)
        im.data = bytes(im.data)
        self.assertEqual(im.read(0x1000, 1), b'\x00')
        for fn in (lambda: im.read(1.0, 1), lambda: im.read(0x1000, True),
                   lambda: im.read(0x1000, 0), lambda: im.section_of(True),
                   lambda: im.relative_addends([1, 2]),
                   lambda: im.relative_addends({True})):
            with self.assertRaises(codec.Reject):
                fn()

    def test_exact_compare_verdicts_and_generated_flows(self):
        self.assertFalse(codec._same((True,), (1,)))
        self.assertFalse(codec._same({'a': True}, {'a': 1}))
        self.assertFalse(codec._same((b'Na', 1), (bytearray(b'Na'), 1)))
        self.assertFalse(codec._same({True: 1}, {1: 1}))
        self.assertTrue(codec._same((b'Na', 1, (2,)), (b'Na', 1, (2,))))
        self.assertEqual(codec._visitor_result_snapshot(
            codec.recon_visitor('str', 'result', b'Na')), ('ok', 0, None, False))
        with self.assertRaises(codec.Reject):
            codec._visitor_result_snapshot(('ok', True, None, False))
        with self.assertRaises(codec.Reject):
            codec._writer_result_snapshot((b'x', (), True))
        with self.assertRaises(codec.Reject):
            codec._record_result_snapshot(((codec.OK_NICHE,), (('u8', 256),)))
        for tag, cap, prefix in codec.writer_inputs():
            got = codec.recon_writer(tag, cap, prefix)
            self.assertTrue(got[0].startswith(prefix + b'"'))
            self.assertTrue(got[0].endswith(b'"'))
            self.assertLessEqual(len(got[0]), got[2])
        for kw in codec.WRITER_NEGATIVES.values():
            caught = sum(1 for tag, cap, prefix in codec.writer_inputs()
                         if codec.recon_writer(tag, cap, prefix)
                         != codec.recon_writer(tag, cap, prefix, **kw))
            self.assertGreater(caught, 0)
        for flag, tag, n, mb, fail in codec.record_inputs():
            words, log = codec.recon_record(flag, tag, n, mb, fail)
            self.assertIn(len(words), (1, 3))
            self.assertTrue(log)
        for kw in codec.RECORD_NEGATIVES.values():
            caught = sum(1 for case in codec.record_inputs()
                         if codec.recon_record(*case) != codec.recon_record(*case, **kw))
            self.assertGreater(caught, 0)
        for text in codec.visitor_inputs():
            tag = codec.recon_classify(text)
            self.assertEqual(tag is not None, text in codec.NAMES)
            got = codec.recon_visitor('bytes', 'tagged', text)
            self.assertEqual(got[0], 'ok' if tag is not None else 'err')
        for fn in (codec.wrong_prefix, codec.wrong_casefold, codec.wrong_swap,
                   codec.wrong_first4, codec.wrong_length_only, codec.wrong_first_byte):
            caught = sum(1 for text in codec.visitor_inputs()
                         if fn(text, codec.NAMES) != codec.recon_classify(text))
            self.assertGreater(caught, 0, fn.__name__)

if __name__ == '__main__':
    unittest.main()
