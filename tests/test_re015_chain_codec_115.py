import hashlib
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import re015_chain_codec_115 as codec  # noqa: E402

PACKET = ROOT / 'research/work-items/RE-015-chain-codec-115'
DATA = codec.TARGET.read_bytes()


def text_offset(va):
    return va - 0x1000


class ChainCodec115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = codec.build(DATA)
        cls.files = codec.render(cls.result)
        cls.image = codec.Image(DATA)
        cls.stubs = {t: codec.grow_stub for t in (0x231e050, 0x43bd910, 0x5963a10)}
        cls.stubs.update({t: codec.error_stub for t in (0x14a1970, 0x17fbba0, 0x2cf1360, 0x2f7fef0, 0x45a8fe0)})

    def mutated_image(self, va, data):
        raw = bytearray(DATA)
        off = text_offset(va) if va >= 0x1419300 else va
        raw[off:off + len(data)] = data
        return codec.Image(bytes(raw))

    def test_digest(self):
        self.assertEqual(hashlib.sha256(DATA).hexdigest(), codec.SHA115)

    def test_reconstruction_matches_every_case(self):
        s = self.result['summary']
        self.assertTrue(s['reconstruction_matches_all'])
        self.assertEqual((s['serializer_matches'], s['serializer_cases']), (360, 360))
        self.assertEqual((s['visitor_matches'], s['visitor_cases']), (33375, 33375))
        self.assertEqual(s['visitor_inputs'], 6675)
        self.assertEqual(s['functions'], 8)
        self.assertEqual(s['decoded_instructions'], 771)

    def test_every_negative_control_is_caught(self):
        self.assertTrue(self.result['summary']['all_negative_controls_caught'])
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

    def test_known_outputs(self):
        img, stubs = self.image, self.stubs
        for va in codec.VISITORS_TAGGED:
            for tag, name in enumerate(codec.NAMES):
                (status, value), _ = codec.run_visitor(img, va, stubs, 'visitor_tagged', name)
                self.assertEqual((status, value), ('ok', 9 | tag << 8))
        for va in codec.VISITORS_RESULT:
            (status, value), _ = codec.run_visitor(img, va, stubs, 'visitor_result', b'Mainnet')
            self.assertEqual((status, value), ('ok', 3))
            (status, _), _ = codec.run_visitor(img, va, stubs, 'visitor_result', b'mainnet')
            self.assertEqual(status, 'err')
        for va in codec.SERIALIZERS:
            got = codec.run_serializer(img, va, stubs, 1, 64, 0)
            self.assertEqual(got[0], b'\xa7Sandbox')
            self.assertEqual(got[1], [])
            self.assertEqual(got[3], 0x8000000000000004)

    def test_mutated_name_immediate_is_detected(self):
        # 0x2690cdc: mov eax, 0x61636f4c ('Loca'); change 'L' to 'l'.
        img = self.mutated_image(0x2690cdd, b'l')
        (status, _), _ = codec.run_visitor(img, 0x2690cd0, self.stubs, 'visitor_tagged', b'Local')
        self.assertEqual(status, 'err')
        self.assertNotEqual(codec.recon_visitor_tagged(b'Local')[0], status)

    def test_mutated_jump_table_is_detected(self):
        # Swap serializer table entries for tags 1 and 2 (rodata VA == file offset).
        e1 = DATA[0x5f2964:0x5f2968]
        e2 = DATA[0x5f2968:0x5f296c]
        raw = bytearray(DATA)
        raw[0x5f2964:0x5f2968] = e2
        raw[0x5f2968:0x5f296c] = e1
        img = codec.Image(bytes(raw))
        got = codec.run_serializer(img, 0x2674b80, self.stubs, 1, 64, 0)
        self.assertNotEqual(got[0], codec.recon_serialize(1, 64, 0)[0])

    def test_mutated_reserve_bound_is_detected(self):
        # 0x2674c7b: cmp rcx,0x6 / jbe at the Sandbox arm; make the bound 0x5.
        site = 0x2674c77
        self.assertEqual(DATA[text_offset(site):text_offset(site) + 4], bytes.fromhex('4883f906'))
        img = self.mutated_image(site + 3, b'\x05')
        got = codec.run_serializer(img, 0x2674b80, self.stubs, 1, 7, 0)
        want = codec.recon_serialize(1, 7, 0)
        self.assertNotEqual(got[1], want[1])

    def test_unsupported_bytes_rejected(self):
        img = self.mutated_image(0x2690cd0, b'\x0f\x0b')  # ud2
        with self.assertRaises(codec.Reject):
            codec.run_visitor(img, 0x2690cd0, self.stubs, 'visitor_tagged', b'Local')

    def test_unmodelled_call_rejected(self):
        with self.assertRaises(codec.Reject):
            codec.run_visitor(self.image, 0x2690cd0, {}, 'visitor_tagged', b'Locax')

    def test_store_outside_scratch_rejected(self):
        m = codec.Machine(self.image, {})
        with self.assertRaises(codec.Reject):
            m.store(0x5f2960, 0, 1)

    def test_variant_tables_read_from_relocations(self):
        rows = self.result['variant_tables']
        self.assertEqual(len(rows), 12)
        self.assertEqual([r[6] for r in rows[:4]], ['Local', 'Sandbox', 'Testnet', 'Mainnet'])
        for table, index, slot, pos, va, length, text in rows:
            r_off, r_info, r_add = struct.unpack_from('<QQq', DATA, int(pos, 16))
            self.assertEqual((r_off, r_info & 0xffffffff, r_add), (int(slot, 16), 8, int(va, 16)))
            self.assertEqual(DATA[int(va, 16):int(va, 16) + length].decode(), text)

    def test_wrong_reconstructions_disagree(self):
        self.assertEqual(codec.wrong_prefix(b'Localx'), 0)
        self.assertIsNone(codec.recon_classify(b'Localx'))
        self.assertEqual(codec.wrong_casefold(b'LOCAL'), 0)
        self.assertIsNone(codec.recon_classify(b'LOCAL'))
        self.assertNotEqual(codec.wrong_swap(b'Sandbox'), codec.recon_classify(b'Sandbox'))


# ---- exact-record tests (appended) ----


def _crafted_image(raw=b'\xc3' + b'\x00' * 63):
    img = codec.Image.__new__(codec.Image)
    img.data = bytes(raw)
    img.secs = [dict(name='.text', type=1, flags=6, address=0x1000, offset=0, size=len(raw))]
    img.rela = dict(name='.rela.dyn', type=4, flags=2, address=0x2000, offset=len(raw), size=0)
    return img


class ExactRecordTests(unittest.TestCase):
    def test_words_and_serializer_records_are_exact(self):
        self.assertEqual(codec.u64(-1), (1 << 64) - 1)  # exact-int wrap is machine semantics
        self.assertEqual(codec.sx(255, 8), -1)
        for fn in (lambda: codec.u64(True), lambda: codec.u64(1.0), lambda: codec.sx(1, True),
                   lambda: codec.sx(True, 8),
                   lambda: codec.recon_serialize(4, 64, 0), lambda: codec.recon_serialize(True, 64, 0),
                   lambda: codec.recon_serialize(-1, 64, 0),
                   lambda: codec.recon_serialize(256, 64, 0), lambda: codec.recon_serialize(1.0, 64, 0),
                   lambda: codec.recon_serialize(0, -1, 0), lambda: codec.recon_serialize(0, 1.0, 0),
                   lambda: codec.recon_serialize(0, True, 5), lambda: codec.recon_serialize(0, 64, -1),
                   lambda: codec.recon_serialize(0, 2, 9), lambda: codec.recon_serialize(0, 64, True),
                   lambda: codec.wrong_serialize_strict(-1, 64, 0),
                   lambda: codec.wrong_serialize_marker(4, 64, 0)):
            with self.assertRaises(codec.Reject):
                fn()
        self.assertEqual(codec.recon_serialize(1, 7, 7)[0], b'\xa7Sandbox')
        self.assertEqual(codec.recon_serialize(3, 64, 0)[0], b'\xa7Mainnet')

    def test_classify_and_visitor_records_are_exact(self):
        for fn in (lambda: codec.recon_classify(bytearray(b'Local')),
                   lambda: codec.recon_classify('Local'),
                   lambda: codec.recon_classify(memoryview(b'Local')),
                   lambda: codec.recon_visitor_tagged(bytearray(b'Local')),
                   lambda: codec.recon_visitor_result('Local'),
                   lambda: codec.wrong_prefix(bytearray(b'Localx')),
                   lambda: codec.wrong_casefold('LOCAL'),
                   lambda: codec.esc(None), lambda: codec.esc(bytearray(b'ab')), lambda: codec.esc('ab')):
            with self.assertRaises(codec.Reject):
                fn()
        self.assertEqual(codec.recon_classify(b'Sandbox'), 1)
        self.assertEqual(codec.recon_visitor_tagged(b'Mainnet'), ('ok', 0x309))
        self.assertEqual(codec.recon_visitor_result(b'Testnet'), ('ok', 2))
        self.assertEqual(codec.recon_visitor_result(b'xx'), ('err', None))
        self.assertEqual(codec.esc(b''), '')

    def test_machine_records_are_exact(self):
        m = codec.Machine(_crafted_image(), {})
        for fn in (lambda: m.store(0x20000000, -1, 1), lambda: m.store(0x20000000, 256, 1),
                   lambda: m.store(0x20000000, 0x112233, 3), lambda: m.load(0x20000000, 0),
                   lambda: m.load(0x20000000, True), lambda: m.load(True, 1),
                   lambda: m.store(0x20000000, 1, -1), lambda: m.get(('reg', True), 2),
                   lambda: m.get(('bogus',), 8), lambda: m.put(('reg', 1), 1.5, 8),
                   lambda: m.put(('reg', 1), 0x11223344, 3), lambda: m.setflags(0x800000, 3, cf=1),
                   lambda: m.setflags(0, 8, cf=1), lambda: m.ea(('mem', None, 1, True, 0, False)),
                   lambda: m.ea(('mem', True, None, 1, 0, False)), lambda: m.ea(('reg', 1)),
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
                   lambda: codec.grow_stub(m, ()),
                   lambda: codec.error_stub(m, ()),
                   lambda: codec.error_stub(m, (0, 0, 0, 0, True))):
            with self.assertRaises(codec.Reject):
                fn()
        self.assertEqual(m.load(codec.VEC_BASE, 8), 8)
        self.assertEqual(codec.grow_stub(m, (codec.VEC_BASE, 8, 1, 1, 1)), 0)
        self.assertEqual(m.load(codec.VEC_BASE, 8), 16)
        self.assertEqual(codec.error_stub(m, (0, 0, 0, 0, 0)), codec.ERR_SENTINEL)

    def test_insn_decode_and_linear_records_are_exact(self):
        with self.assertRaises(codec.Reject):
            codec.Insn(op='ret', bogus=1)
        img = _crafted_image()
        ins = codec.decode(img, 0x1000)
        self.assertEqual(ins.op, 'ret')
        for fn in (lambda: codec.decode(_crafted_image(), True), lambda: codec.decode(_crafted_image(), 4096.0),
                   lambda: codec.linear(_crafted_image(), 0x1010, 0x1000),
                   lambda: codec.linear(_crafted_image(), 0x1000, 4097.0),
                   lambda: codec.callee_of(_crafted_image(), 1.0, 0x1001),
                   lambda: codec.callee_of(_crafted_image(), 0x1010, 0x1000)):
            with self.assertRaises(codec.Reject):
                fn()
        self.assertEqual([r.op for r in codec.linear(_crafted_image(), 0x1000, 0x1001)], ['ret'])
        self.assertEqual(codec.callee_of(_crafted_image(), 0x1000, 0x1001), [])

    def test_driver_and_render_records_are_exact(self):
        ret = lambda: _crafted_image(b'\x48\x89\xf8\xc3' + b'\x00' * 60)
        for fn in (lambda: codec.run_serializer(ret(), 0x1000, {}, 4, 64, 0),
                   lambda: codec.run_serializer(ret(), 0x1000, {}, 256, 64, 0),
                   lambda: codec.run_serializer(ret(), 0x1000, {}, 0, -1, 0),
                   lambda: codec.run_serializer(ret(), 0x1000, {}, 0, 1.0, 0),
                   lambda: codec.run_serializer(ret(), 0x1000, {}, 0, 2, 9),
                   lambda: codec.run_visitor(ret(), 0x1000, {}, 'visitor_tagged', 'Local'),
                   lambda: codec.run_visitor(ret(), 0x1000, {}, 'visitor_tagged', bytearray(b'Local')),
                   lambda: codec.run_visitor(ret(), 0x1000, {}, 'bogus', b'Local'),
                   lambda: codec.run_visitor(ret(), 0x1000, {}, 'visitor_tagged', b'x' * 40),
                   lambda: codec.run_visitor(_crafted_image(), 0x1000, {}, 'visitor_tagged', b'Local'),
                   lambda: codec.build('x'), lambda: codec.build(bytearray(b'x')),
                   lambda: codec.tsv(('a',), [(True,)]), lambda: codec.tsv(('a',), [(1.5,)]),
                   lambda: codec.tsv(('a', 'b'), [(1,)]), lambda: codec.render({}),
                   lambda: codec.render({'functions': []})):
            with self.assertRaises(codec.Reject):
                fn()
        got = codec.run_serializer(ret(), 0x1000, {}, 1, 64, 0)
        self.assertEqual(got[2], 0)
        # A machine-written final length past the appended marker+name window
        # is refused before any data is materialised.
        huge = _crafted_image(b'\x48\xc7\xc0\x00\x00\x00\x30\x48\xc7\x40\x10\xff\xff\xff\x7f\xc3' + b'\x00' * 49)
        with self.assertRaises(codec.Reject):
            codec.run_serializer(huge, 0x1000, {}, 1, 64, 0)
        self.assertEqual(codec.tsv(('a', 'b'), [(1, 'x')]), 'a\tb\n1\tx\n')

if __name__ == '__main__':
    unittest.main()
