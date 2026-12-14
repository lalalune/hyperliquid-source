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



class _FakeImage:
    def __init__(self):
        self.cache = {}

    def read(self, va, n):
        return bytes([0x90] * n)


class ExactRecordTests(unittest.TestCase):
    def _main(self):
        return {0: tool.NICHE_MAIN, 0x30: 0, 0x78: 0, 0x90: tool.NONE_90}

    def _hip3(self):
        return {0: 0, 0x30: 0, 0x78: 0, 0x90: tool.NONE_90}

    def test_exact_words_and_flags_refused(self):
        for bad in (True, 1.0, '1', None):
            with self.assertRaises(tool.Reject):
                tool.u64(bad)
        self.assertEqual(tool.u64(-1), tool.MASK)
        self.assertEqual(tool.u64(2 ** 64), 0)
        with self.assertRaises(tool.Reject):
            tool.sx(1, True)
        c = tool.SERIALIZERS[0]
        for flag in (True, 1.0, 256, -1):
            with self.assertRaises(tool.Reject):
                tool.recon_serialize(c, flag, self._main(), 64, 0, None)
        with self.assertRaises(tool.Reject):
            tool.recon_serialize(c, 0, self._main(), 64, 0, True)

    def test_exact_value_records_refused_before_writes(self):
        c = tool.SERIALIZERS[0]
        with self.assertRaises(tool.Reject):
            tool.recon_serialize(c, 0, {0: 0}, 64, 0, None)
        bad = self._hip3()
        bad[0x30] = 2 ** 64
        with self.assertRaises(tool.Reject):
            tool.recon_serialize(c, 0, bad, 64, 0, None)
        with self.assertRaises(tool.Reject):
            tool.recon_serialize(c, 0, self._main(), -1, 0, None)
        with self.assertRaises(tool.Reject):
            tool.recon_serialize(c, 0, self._main(), 2, 5, None)
        with self.assertRaises(tool.Reject):
            tool.recon_serialize(c, 0, self._main(), 64, 0, None, dict(bogus=1))
        with self.assertRaises(tool.Reject):
            tool.recon_serialize(c, 0, self._hip3(), 64, 0, None, dict(count=lambda a, b, cc: 3.0))
        with self.assertRaises(tool.Reject):
            tool.recon_serialize(c, 0, self._main(), 64, 0, None, dict(main_order=('zz',)))
        log = []
        w = tool.Writer(64, 0, log)
        with self.assertRaises(tool.Reject):
            w.put([65, 66])
        with self.assertRaises(tool.Reject):
            w.fixstr(b'x' * 32)
        self.assertEqual(bytes(w.data), b'')
        self.assertEqual(log, [])
        self.assertEqual(w.len, 0)

    def test_exact_variant_names_refused(self):
        for bad in (bytearray(b'Main'), 'Main', [77, 97, 105, 110], None):
            with self.assertRaises(tool.Reject):
                tool.recon_classify(bad)
            with self.assertRaises(tool.Reject):
                tool.recon_visitor(bad)
        with self.assertRaises(tool.Reject):
            tool.wrong_prefix(bytearray(b'Main'))
        self.assertEqual(tool.recon_visitor(b'Main'), ('ok', 0x09))

    def test_exact_machine_records_refused(self):
        m = tool.Machine(_FakeImage(), {})
        m.store(0x1000_0000, 0x1122334455667788, 8)
        self.assertEqual(m.load(0x1000_0000, 8), 0x1122334455667788)
        for fn in (lambda: m.store(0x1000_0000, -1, 8),
                   lambda: m.store(0x1000_0000, 1, 3),
                   lambda: m.store(0x1000_0000, 256, 1),
                   lambda: m.load(0x1000_0000, 0),
                   lambda: m.load(0x1000_0000, True),
                   lambda: m.get(('reg', True), 8),
                   lambda: m.get(('bogus',), 8),
                   lambda: m.get(('reg', 16), 8),
                   lambda: m.put(('reg', 0), 2.0, 8),
                   lambda: m.setflags(0, 3),
                   lambda: m.setflags(0, 8, cf=1),
                   lambda: m.run(0x1000, limit=True)):
            with self.assertRaises(tool.Reject):
                fn()
        m.mem[0x1000_0010] = 300
        with self.assertRaises(tool.Reject):
            m.load(0x1000_0010, 1)
        with self.assertRaises(tool.Reject):
            tool.Insn(va=1, length=1, raw=b'\x90', op='ret', bogus=5)
        with self.assertRaises(tool.Reject):
            tool.Insn(va=1, length=1, raw=b'\x90', op='ret', w=False, size=3)
        with self.assertRaises(tool.Reject):
            tool.Insn(va=1, length=2, raw=b'\x90', op='ret', w=False, size=4)

    def test_exact_compare_verdicts(self):
        ok = (tool.OK_WORD, tool.PATTERN, tool.PATTERN)
        got = (b'', [], True, ok)
        want = (b'', [], 1, ok)
        self.assertFalse(tool._ser_result_snapshot(got))
        self.assertTrue(tool._ser_result_snapshot(want))
        self.assertFalse(tool._same(got, want))
        self.assertFalse(tool._visitor_result_snapshot(('ok', True)))
        self.assertTrue(tool._visitor_result_snapshot(('ok', 0x109)))
        self.assertFalse(tool._same(('ok', True), ('ok', 1)))

    def test_exact_runner_records_refused_before_stores(self):
        img = _FakeImage()
        c = tool.SERIALIZERS[0]
        with self.assertRaises(tool.Reject):
            tool.run_serializer(img, c, {}, 256, self._main(), 64, 0)
        bad = self._main()
        bad[0] = -1
        with self.assertRaises(tool.Reject):
            tool.run_serializer(img, c, {}, 0, bad, 64, 0)
        with self.assertRaises(tool.Reject):
            tool.run_serializer(img, c, {}, 0, self._main(), 2, 5)
        with self.assertRaises(tool.Reject):
            tool.run_visitor(img, 0x2b94d80, {}, bytearray(b'Main'), 0x644cbb0)
        with self.assertRaises(tool.Reject):
            tool.run_visitor(img, 0x2b94d80, {}, b'Main', 1.0)
        with self.assertRaises(tool.Reject):
            tool.Script(c, True)
        with self.assertRaises(tool.Reject):
            tool.describe_value(tool.IN_BASE + 0.0)
        with self.assertRaises(tool.Reject):
            tool.make_stubs(img, c, tool.Script(c, None), 1.0)

    def test_model_flows_and_mutants(self):
        cases = 0
        for c in tool.SERIALIZERS:
            for flag in (0, 1, 2, 0xff):
                for _label, value in tool.value_cases():
                    for cap, length in ((0, 0), (5, 0), (64, 5), (256, 0)):
                        r = tool.recon_serialize(c, flag, value, cap, length, None)
                        self.assertTrue(tool._ser_result_snapshot(r))
                        cases += 1
        self.assertGreater(cases, 500)
        for name, variant in tool.WRONG_SERIALIZERS.items():
            caught = 0
            for c in tool.SERIALIZERS:
                for flag in (0, 1, 2):
                    for _label, value in tool.value_cases():
                        for spare in range(0, 40):
                            good = tool.recon_serialize(c, flag, value, spare, 0, None)
                            bad = tool.recon_serialize(c, flag, value, spare, 0, None, variant)
                            caught += not tool._same(good, bad)
            self.assertGreater(caught, 0, name)
        inputs = tool.visitor_inputs()
        for wrong in (tool.wrong_prefix, tool.wrong_casefold, tool.wrong_swap, tool.wrong_three_bytes):
            self.assertTrue(any(not tool._same(wrong(t), tool.recon_classify(t)) for t in inputs))

if __name__ == '__main__':
    unittest.main()
