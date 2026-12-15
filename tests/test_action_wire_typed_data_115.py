import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import action_wire_typed_data_115 as T  # noqa: E402

WORK = ROOT / 'research' / 'work-items' / 'action-wire-typed-data-structs-115'
DATA = T.TARGET.read_bytes()


class KeccakTests(unittest.TestCase):
    def test_known_vectors(self):
        self.assertEqual(T.keccak256(b'').hex(), 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470')
        self.assertEqual(T.keccak256(b'abc').hex(), '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45')

    def test_multi_block_input(self):
        self.assertEqual(T.keccak256(b'a' * 200), T.keccak256(b'a' * 200))
        self.assertNotEqual(T.keccak256(b'a' * 136), T.keccak256(b'a' * 137))

    def test_transfer_event_topic(self):
        self.assertEqual(T.keccak256(b'Transfer(address,address,uint256)').hex(),
                         'ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef')


class ImageTests(unittest.TestCase):
    def test_wrong_digest_is_rejected(self):
        with self.assertRaises(T.Reject):
            T.build(DATA[:-1] + bytes([DATA[-1] ^ 1]))

    def test_nobits_sections_are_not_mapped(self):
        img = T.Image(DATA)
        self.assertTrue(all(s['type'] != 8 for s in img.secs))

    def test_read_outside_image_fails(self):
        with self.assertRaises(T.Unsupported):
            T.Image(DATA).read(0x10, 1)

    def test_patch_changes_read(self):
        img = T.Image(DATA)
        old = img.read(0x43d5840, 1)
        img.patch[0x43d5840] = old[0] ^ 0xff
        self.assertNotEqual(img.read(0x43d5840, 1), old)


class FunctionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.img = T.Image(DATA)
        cls.funcs = T.find_functions(DATA)

    def test_function_count_and_slots(self):
        self.assertEqual(len(self.funcs), 41)
        self.assertEqual(sorted(set(f[2] for f in self.funcs)), [0x6475948, 0x6488038])
        self.assertEqual(sum(1 for f in self.funcs if f[2] == 0x6475948), 1)

    def test_usd_send_spec(self):
        spec = T.spec_of(self.img, 0x43d3130)
        self.assertEqual(spec['name'], b'UsdSend')
        self.assertEqual([f[0] for f in spec['fields']], [b'hyperliquidChain', b'destination', b'amount', b'time'])
        text = T.encode_type(T.PREFIX + spec['name'], spec['fields'])
        self.assertEqual(text, b'HyperliquidTransaction:UsdSend(string hyperliquidChain,string destination,string amount,uint64 time)')

    def test_multisig_envelope_spec(self):
        spec = T.spec_of(self.img, 0x3bca050)
        self.assertEqual(spec['name'], b'SendMultiSig')
        self.assertEqual(spec['fields'][1], (b'multi_sig_action_hash', T.TAG_BASE + 7, 32))
        self.assertEqual(spec['fields'][2], (b'nonce', T.TAG_BASE + 3, 64))

    def test_alloc_failure_stops_before_constructor(self):
        outcome, events, sret, m = T.observe(self.img, 0x43d3130, 3, 'alloc-fail-0')
        self.assertEqual(outcome, 'alloc_error')
        self.assertEqual([e[0] for e in events], ['format_type_name', 'alloc', 'alloc_error'])
        self.assertIsNone(sret)

    def test_second_alloc_failure_is_not_reached(self):
        outcome, events, sret, m = T.observe(self.img, 0x43d3130, 3, 'alloc-fail-1')
        self.assertEqual(outcome, 'ok')
        self.assertEqual(sret[0], 0)

    def test_stack_garbage_does_not_change_result(self):
        a = T.observe(self.img, 0x44290c0, 1, 'ok')[:3]
        b = T.observe(self.img, 0x44290c0, 2, 'ok-shifted')[:3]
        self.assertEqual(a, b)

    def test_literal_scan_matches_run(self):
        text = [s for s in T.elf_index.sections(DATA) if s['name'] == '.text'][0]
        start, end = self.funcs[0][0], self.funcs[0][1]
        lits = T.static_literals(DATA, start, end, text)
        self.assertEqual([self.img.read(p, n) for p, n in lits], [b'multi_sig_action_hash', b'nonce'])

    def test_unknown_opcode_is_unsupported(self):
        with self.assertRaises(T.Unsupported):
            T.run_clean(self.img, 0x10)

    def test_type_word_table(self):
        self.assertEqual(T.solidity_type(T.TAG_BASE + 3, 32), 'uint32')
        self.assertEqual(T.solidity_type(T.TAG_BASE + 7, 32), 'bytes32')
        with self.assertRaises(T.Reject):
            T.solidity_type(T.TAG_BASE + 6, 0)


class ControlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.img = T.Image(DATA)
        cls.spec = T.spec_of(cls.img, 0x43d3130)

    def test_clean_model_agrees(self):
        for variant in T.VARIANTS:
            self.assertTrue(T.agree(self.img, self.spec, 5, variant)[0], variant)

    def test_every_mutant_is_caught_on_usd_send(self):
        for mut in T.MUTANTS:
            if mut == 'bool-as-string':
                continue    # UsdSend has no bool; covered on a bool-bearing struct below
            self.assertTrue(T.caught(self.img, self.spec, mut), mut)

    def test_bool_mutant_on_bool_struct(self):
        spec = T.spec_of(self.img, 0x43d1c50)
        self.assertTrue(T.caught(self.img, spec, 'bool-as-string'))
        self.assertFalse(T.caught(self.img, spec))

    def test_byte_corruption_is_caught(self):
        sites = T.patch_sites(self.img, self.spec)
        self.assertEqual(sorted(sites), ['alloc', 'bits', 'count', 'len'])
        for kind, va in sites.items():
            old = self.img.read(va, 1)[0]
            self.img.patch[va] = old ^ 0x04
            try:
                self.assertTrue(T.caught(self.img, self.spec), kind)
            finally:
                del self.img.patch[va]
        self.assertFalse(T.caught(self.img, self.spec))

    def test_out_of_range_start_is_caught(self):
        fake = dict(self.spec)
        for addr in (0, 0x10, 0x7b97b8, 0x7fffffff):
            fake['start'] = addr
            self.assertTrue(T.caught(self.img, fake), addr)


class ArtifactTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = T.build(DATA)

    def test_all_cases_match(self):
        self.assertEqual(self.result['total'], self.result['matched'])
        self.assertGreaterEqual(self.result['total'], 10000)

    def test_all_negatives_detected(self):
        self.assertGreaterEqual(len(self.result['negatives']), 30)
        self.assertTrue(all(r[3] for r in self.result['negatives']))

    def test_committed_files_are_regenerated_exactly(self):
        for name, text in T.render(self.result, T.WORK_NAME).items():
            self.assertEqual((WORK / name).read_text(encoding='ascii'), text, name)

    def test_manifest_covers_every_file(self):
        listed = dict()
        for line in (WORK / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split('  ')
            listed[name] = digest
        files = sorted(p.name for p in WORK.iterdir() if p.name != 'MANIFEST.sha256')
        self.assertEqual(sorted(listed), files)
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((WORK / name).read_bytes()).hexdigest(), digest, name)


# ---- exact-record tests (appended) ----
try:
    codec
except NameError:
    codec = T


class ExactRecordTests(unittest.TestCase):
    TB = codec.TAG_BASE
    SPEC = dict(name=b'usdSend', record_flag=0, fields=((b'hyperliquidChain', codec.TAG_BASE + 5, 0),
                (b'destination', codec.TAG_BASE + 0, 0), (b'amount', codec.TAG_BASE + 3, 64),
                (b'isTestnet', codec.TAG_BASE + 4, 0)))

    def test_type_words_and_payloads(self):
        self.assertEqual(codec.solidity_type(self.TB + 3, 64), 'uint64')
        self.assertEqual(codec.solidity_type(self.TB + 7, 32), 'bytes32')
        self.assertEqual(codec.solidity_type(self.TB + 0, 0), 'address')
        for tag, payload in ((self.TB + 3, True), (self.TB + 3, 1.5), (self.TB + 3, -1), (self.TB + 3, 0),
                             (self.TB + 3, 7), (self.TB + 3, 264), (self.TB + 7, 33), (self.TB + 7, 0),
                             (float(self.TB + 3), 64), ('x', 0), (self.TB + 2, 0), (True, 0)):
            with self.assertRaises(codec.Reject):
                codec.solidity_type(tag, payload)
        self.assertEqual(codec.encode_type(b'HyperliquidTransaction:usdSend', self.SPEC['fields']),
                         b'HyperliquidTransaction:usdSend(string hyperliquidChain,address destination,uint64 amount,bool isTestnet)')
        for tname, fields in (('T', self.SPEC['fields']), (b'T', [('a', self.TB + 5, 0)]),
                              (b'T', [(bytearray(b'a'), self.TB + 5, 0)]), (b'T', [[b'a', self.TB + 5, 0]]),
                              (b'T', [(b'a', self.TB + 5)]), (b'T', []), (bytearray(b'T'), self.SPEC['fields'])):
            with self.assertRaises(codec.Reject):
                codec.encode_type(tname, fields)

    def test_field_records_and_digest(self):
        rows = ((b'a', 16, self.TB + 3, 64), (b'b', 1, self.TB + 5, 0xdead))
        self.assertEqual(codec.normal_fields(rows), ((b'a', self.TB + 3, 64), (b'b', self.TB + 5, 0)))
        self.assertEqual(len(codec.struct_digest(b'T', rows)), 32)
        for bad in ([(b'a', 16, self.TB + 3, True)], [(b'a', 16, self.TB + 3, 7)], [('a', 16, self.TB + 5, 0)],
                    [(b'a', '16', self.TB + 5, 0)], [(b'a', 16, self.TB + 2, 0)], [[b'a', 16, self.TB + 5, 0]], []):
            with self.assertRaises(codec.Reject):
                codec.normal_fields(tuple(bad) if bad and type(bad[0]) is list else bad)
        with self.assertRaises(codec.Reject):
            codec.struct_digest(bytearray(b'T'), rows)
        self.assertEqual(codec.keccak256(b'').hex(), 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470')
        for bad in ('abc', bytearray(b'abc'), None):
            with self.assertRaises(codec.Reject):
                codec.keccak256(bad)

    def test_reconstruction_records(self):
        outcome, events, sret = codec.reconstruct(self.SPEC, 'ok')
        self.assertEqual(outcome, 'ok')
        self.assertEqual(len(sret), 33)
        self.assertEqual(codec.reconstruct(self.SPEC, 'alloc-fail-0')[0], 'alloc_error')
        for spec, variant, mut in ((self.SPEC, 'bogus', None), (self.SPEC, None, None), (self.SPEC, 'ok', 'bogus'),
                                   (dict(self.SPEC, name='usdSend'), 'ok', None), (dict(self.SPEC, record_flag=True), 'ok', None),
                                   (dict(self.SPEC, record_flag=1.5), 'ok', None), (dict(self.SPEC, fields=list(self.SPEC['fields'])), 'ok', None),
                                   (dict(self.SPEC, fields=()), 'ok', None), (dict(self.SPEC, fields=((b'h', self.TB + 5, 0), (b'd', self.TB + 2, 0))), 'ok', None),
                                   (dict(self.SPEC, fields=((b'h', self.TB + 5, 0), (b'd', self.TB + 3, 7))), 'ok', None),
                                   ({'record_flag': 0, 'fields': self.SPEC['fields']}, 'ok', None)):
            with self.assertRaises(codec.Reject):
                codec.reconstruct(spec, variant, mut)
        with self.assertRaises(codec.Reject):
            codec.model_variant('bogus')
        # wrong reconstructions still diverge from the unmutated model
        base = codec.reconstruct(self.SPEC, 'ok')
        for mut in ('prefix', 'alloc-size', 'reverse', 'drop-last', 'bits', 'bool-as-string', 'first-name', 'count', 'hash', 'no-drops', 'sret-tag'):
            self.assertNotEqual(codec.reconstruct(self.SPEC, 'ok', mut), base, mut)
        self.assertNotEqual(codec.reconstruct(self.SPEC, 'alloc-fail-0', 'no-alloc-error'), codec.reconstruct(self.SPEC, 'alloc-fail-0'))

    def test_machine_records(self):
        img = codec.Image(b'')
        m = codec.Machine(img, 0)
        m.write(0x1000, 1, 0xff)
        self.assertEqual(m.read(0x1000, 1), b'\xff')
        m.write(0x1000, 8, (1 << 64) - 1)
        self.assertEqual(m.read_int(0x1000, 8), (1 << 64) - 1)
        m.write(0x1000, 16, (1 << 128) - 1)
        self.assertEqual(m.read_int(0x1000, 16), (1 << 128) - 1)
        before = dict(m.mem)
        for addr, n, value in ((0x1000, 1, -1), (0x1000, 1, 256), (0x1000, 1, 1.5), (0x1000, 1, True),
                               (0x1000, 3, 5), (0x1000, 0, 5), (1.5, 1, 5), (True, 1, 5)):
            with self.assertRaises(codec.Reject):
                m.write(addr, n, value)
        self.assertEqual(m.mem, before)
        with self.assertRaises(codec.Reject):
            m.set_rm('reg', True, 8, 7)
        with self.assertRaises(codec.Reject):
            m.set_rm('bogus', ('rip', 0x2000), 8, 7)
        with self.assertRaises(codec.Reject):
            m.get_rm('bogus', ('rip', 0x2000), 8)
        with self.assertRaises(codec.Reject):
            m.ea(('reg', 1))
        with self.assertRaises(codec.Reject):
            m.ea(('rb', 1, 1.5))
        with self.assertRaises(codec.Reject):
            m.flags(0, 3, carry=1)
        with self.assertRaises(codec.Reject):
            m.flags(0, 8, carry=5)
        with self.assertRaises(codec.Reject):
            m.alu('add', 1.5, 2, 8)
        with self.assertRaises(codec.Reject):
            m.push(True)
        with self.assertRaises(codec.Reject):
            m.run(0x1000, limit=True)
        with self.assertRaises(codec.Reject):
            codec.Machine(img, True)
        with self.assertRaises(codec.Reject):
            codec.Machine(object(), 0)
        class _SubImage(codec.Image):
            pass
        with self.assertRaises(codec.Reject):
            codec.Machine(_SubImage(b''), 0)
        with self.assertRaises(codec.Reject):
            codec.Image('abc')
        # exact machine semantics preserved: wrap in alu/flags for in-range words
        self.assertEqual(m.alu('add', (1 << 64) - 1, 1, 8), 0)
        self.assertEqual(m.cf, 1)

    def test_event_and_output_records(self):
        ev = [('format_type_name', 0, b'usdSend'), ('alloc', 16, 'ok'), ('str_to_string', b'destination'),
              ('struct_new', b'T', 1, ((b'a', 16, self.TB + 5, 0),), b'd' * 32), ('dealloc', 16, 0), ('drop_type',)]
        self.assertEqual(codec.normalise_events(ev)[0], ('format_type_name', 0, b'usdSend'))
        self.assertEqual(codec.normalise_events([('format_type_name', 0, b'x', True, 0x1234)])[0],
                         ('format_type_name', 0, b'x'))
        for bad in ([('bogus', 1)], [('struct_new', b'T', 2, ((b'a', 16, self.TB + 5, 0),), b'd' * 32)],
                    [('struct_new', b'T', 1, [('a', 16, self.TB + 5, 0)], b'd' * 32)], [('format_type_name', True, b'x')],
                    [('alloc', 16, 'maybe')], [('dealloc', 1.5, 0)], [('format_type_name', 0, b'x', 1, 0)],
                    [('format_type_name', 0, b'x', True, 'fn')], [('format_type_name', 0, b'x', True, True)], 'nope', [42]):
            with self.assertRaises(codec.Reject):
                codec.normalise_events(bad)
        self.assertEqual(codec.ascii_name(b'abc'), 'abc')
        with self.assertRaises(codec.Reject):
            codec.ascii_name('abc')
        with self.assertRaises(codec.Reject):
            codec.render({'specs': []}, 'w')
        minimal = dict(specs=[], total=0, matched=0, cases=[], cov={}, per_variant={},
                       lit_total=0, lit_ok=0, negatives=[])
        self.assertIn('summary.json', codec.render(minimal, 'w'))
        class _SubStr(str):
            pass
        for bad_name in (_SubStr('w'), b'w', 'w\u00e9', 5, None):
            with self.assertRaises(codec.Reject):
                codec.render(minimal, bad_name)
        with self.assertRaises(codec.Reject):
            codec.build('not bytes')

if __name__ == '__main__':
    unittest.main()
