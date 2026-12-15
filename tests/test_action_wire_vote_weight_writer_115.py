import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import action_wire_vote_weight_writer_115 as w  # noqa: E402

DATA = w.TARGET.read_bytes()
IMAGE = w.Image(DATA)
FAM = w.FAMILIES[0]


class Reconstruction(unittest.TestCase):
    """The pure-Python reconstruction on its own, against hand-computed encodings."""

    def test_uint_forms(self):
        cases = {0: '00', 127: '7f', 128: 'cc80', 255: 'ccff', 256: 'cd0100', 65535: 'cdffff',
                 65536: 'ce00010000', (1 << 32) - 1: 'ceffffffff', 1 << 32: 'cf0000000100000000',
                 w.MASK: 'cfffffffffffffffff'}
        for value, expected in cases.items():
            got = w.recon_writer(value, 64, 0)
            self.assertEqual(got[0], 'ok')
            self.assertEqual(got[1], expected, value)
            self.assertEqual(got[2], len(expected) // 2)

    def test_record_forms(self):
        got = w.recon_record(1, 0, 5, 64, 0)
        self.assertEqual(bytes.fromhex(got[1]), b'\x82\xa6choice\xa3yes\xa6weight\x05')
        got = w.recon_record(0, 1, 300, 64, 0)
        self.assertEqual(bytes.fromhex(got[1]), b'\x92\xa2no\xcd\x01\x2c')
        got = w.recon_record(2, 0, 5, 64, 0)
        self.assertEqual(bytes.fromhex(got[1]), b'\xb2\xa6choice\xa3yes\x05')
        got = w.recon_record(3, 1, 5, 64, 0)
        self.assertEqual(bytes.fromhex(got[1]), b'\xa2\xa6choice\xa2no\x05')
        got = w.recon_record(0, 77, 1 << 40, 64, 0)
        self.assertEqual(bytes.fromhex(got[1]), b'\x92\xa7abstain\xcf\x00\x00\x01\x00\x00\x00\x00\x00')

    def test_reserve_edges(self):
        # one-byte reserve only when the buffer is exactly full; wider ones when fewer than n bytes are spare
        self.assertEqual(w.recon_writer(5, 3, 3)[6], ((3, 1),))
        self.assertEqual(w.recon_writer(5, 4, 3)[6], ())
        self.assertEqual(w.recon_writer(300, 7, 5)[6], ((6, 2),))
        self.assertEqual(w.recon_writer(300, 8, 5)[6], ())

    def test_grow_rules(self):
        self.assertEqual(w.recon_reserve_call(0, 0x100, 0, 1, 1, 1)[1], 8)
        self.assertEqual(w.recon_reserve_call(0, 0x100, 0, 1, 1, 2)[1], 4)
        self.assertEqual(w.recon_reserve_call(0, 0x100, 0, 1, 1, 0x401)[1], 1)
        self.assertEqual(w.recon_reserve_call(100, 0x100, 0, 1, 1, 1)[1], 200)
        self.assertEqual(w.recon_reserve_call(3, 0x100, 90, 10, 1, 1)[1], 100)
        self.assertEqual(w.recon_reserve_call(1 << 63, 0x100, 0, 1, 1, 1)[1], 8)
        self.assertEqual(w.recon_reserve_call(8, 0x100, w.MASK, 1, 1, 1), ('abort', 0, w.MASK))
        self.assertEqual(w.recon_reserve_call(8, 0x100, 0, 1, 1, 0), ('abort', 0, 0))
        self.assertEqual(w.recon_reserve_call(8, 0x100, 8, 1, 1, 1, fail=True), ('abort', w.ERR1, w.ERR2))

    def test_status_branch(self):
        got = w.recon_record(0, 0, 9, 64, 0, status=(1, 0x55))
        self.assertEqual(got[5][:48], (w.BORROWED.to_bytes(8, 'little') + (1).to_bytes(8, 'little')
                                       + (0x55).to_bytes(8, 'little')).hex())

    def test_out_of_range_inputs(self):
        with self.assertRaises(ValueError):
            w.recon_writer(1 << 64, 8, 0)
        with self.assertRaises(ValueError):
            w.recon_record(0, 256, 1, 8, 0)
        with self.assertRaises(ValueError):
            w.recon_record(0, 0, -1, 8, 0)


class Machinery(unittest.TestCase):
    def test_binary_digest(self):
        self.assertEqual(hashlib.sha256(DATA).hexdigest(), w.SHA115)

    def test_bodies_are_fde_extents(self):
        _, recs, _ = w.fde_extents.fde_extents(DATA)
        starts = {r['start']: r for r in recs}
        for fam in w.FAMILIES:
            for va in fam[:3]:
                self.assertIn(va, starts)
        self.assertEqual(starts[0x231e050]['end'] - 0x231e050, 142)
        self.assertEqual(starts[0x25e9f10]['end'] - 0x25e9f10, 901)
        self.assertEqual(starts[0x241cb90]['end'] - 0x241cb90, 1048)

    def test_every_body_decodes_to_its_fde_end(self):
        _, recs, _ = w.fde_extents.fde_extents(DATA)
        starts = {r['start']: r for r in recs}
        for fam in w.FAMILIES:
            for va in fam[:3]:
                rows = w.linear_rows(IMAGE, va, starts[va]['end'])
                self.assertEqual(sum(r.length for r in rows), starts[va]['end'] - va)

    def test_reject_unknown_start(self):
        _, recs, _ = w.fde_extents.fde_extents(DATA)
        with self.assertRaises(w.Reject):
            w.require_start({r['start']: r for r in recs}, 0x241cba5)

    def test_reject_wrong_digest(self):
        bad = bytearray(DATA)
        bad[12345] ^= 1
        with self.assertRaises(w.Reject):
            w.build_guard(bad)

    def test_decoder_new_forms(self):
        cases = {0x241cba9: ('shl', 4), 0x25e9f21: ('test', None), 0x25e9fd4: ('bswap', None),
                 0x25e9f78: ('rol', 8), 0x231e079: ('cmov', 7), 0x231e086: ('setcc', 2)}
        for va, (op, imm) in cases.items():
            ins = w.decode(IMAGE, va)
            self.assertEqual(ins.op, op, hex(va))
            if imm is not None:
                self.assertEqual(ins.imm, imm, hex(va))


class Interpreter(unittest.TestCase):
    """Original machine code against the reconstruction, spot checks on every family."""

    def test_writer_all_families(self):
        for fam in w.FAMILIES:
            for value in (0, 127, 128, 255, 256, 65535, 65536, 1 << 32, w.MASK):
                for cap, length in ((16, 0), (3, 3), (7, 5)):
                    got, _ = w.run_writer(IMAGE, fam, value, cap, length)
                    self.assertEqual(got, w.recon_writer(value, cap, length), (hex(fam[1]), value, cap, length))

    def test_record_all_families(self):
        for fam in w.FAMILIES:
            for flag in (0, 1, 2, 3, 255):
                for tag in (0, 1, 2, 200):
                    for cap, length in ((64, 0), (1, 1), (8, 5), (12, 6)):
                        p = (flag, tag, 70000, cap, length, False, None)
                        got, _ = w.run_record(IMAGE, fam, *p)
                        self.assertEqual(got, w.recon_record(*p), (hex(fam[0]), p))

    def test_record_writer_error_passthrough(self):
        for fam in w.FAMILIES:
            p = (1, 1, 5, 40, 0, False, (3, 0x99))
            got, _ = w.run_record(IMAGE, fam, *p)
            self.assertEqual(got, w.recon_record(*p))
            self.assertEqual(bytes.fromhex(got[5][:48])[:8], w.BORROWED.to_bytes(8, 'little'))

    def test_allocation_failure_aborts(self):
        for fam in w.FAMILIES:
            got, _ = w.run_writer(IMAGE, fam, 300, 3, 3, True)
            self.assertEqual(got, ('abort', w.ERR1, w.ERR2))
            got, _ = w.run_reserve(IMAGE, fam, 8, 0x4444_0000, 8, 1, 1, 1, True)
            self.assertEqual(got, ('abort', w.ERR1, w.ERR2))

    def test_reserve_overflow_and_zero_element(self):
        for fam in w.FAMILIES:
            got, _ = w.run_reserve(IMAGE, fam, 8, 0x4444_0000, w.MASK, 2, 1, 1)
            self.assertEqual(got, ('abort', 0, w.MASK))
            got, _ = w.run_reserve(IMAGE, fam, 8, 0x4444_0000, 4, 2, 1, 0)
            self.assertEqual(got, ('abort', 0, 4))

    def test_three_copies_agree(self):
        outs = {tuple(w.run_record(IMAGE, fam, 1, 1, 77777, 11, 3)[0] for fam in [f]) for f in w.FAMILIES}
        self.assertEqual(len(outs), 1)


class Controls(unittest.TestCase):
    """The comparison must notice a wrong reconstruction, a damaged code byte and bad input."""

    def test_wrong_threshold_caught(self):
        bad = w.recon_writer(127, 16, 0, plan=lambda v: w.uint_plan(v, th=(0x7f, 0x100, 0x10000, 1 << 32)))
        got, _ = w.run_writer(IMAGE, FAM, 127, 16, 0)
        self.assertNotEqual(bad, got)

    def test_wrong_endianness_caught(self):
        bad = w.recon_writer(0x1234, 16, 0, plan=lambda v: w.uint_plan(v, big=False))
        got, _ = w.run_writer(IMAGE, FAM, 0x1234, 16, 0)
        self.assertNotEqual(bad, got)

    def test_wrong_header_caught(self):
        bad = w.recon_record(1, 0, 1, 16, 0, header=lambda f: 0x92 if f else 0x82)
        got, _ = w.run_record(IMAGE, FAM, 1, 0, 1, 16, 0)
        self.assertNotEqual(bad, got)

    def test_corrupted_code_byte_caught(self):
        patched = w.PatchedImage(IMAGE, {0x25e9f18 + 4: 0x03})   # cmp $0x100 -> cmp $0x300
        good, _ = w.run_writer(IMAGE, FAM, 0x200, 16, 0)
        bad, _ = w.run_writer(patched, FAM, 0x200, 16, 0)
        self.assertEqual(good[1], 'cd0200')
        self.assertNotEqual(good, bad)

    def test_corrupted_reserve_byte_caught(self):
        patched = w.PatchedImage(IMAGE, {0x231e092 + 1: 0x0c})   # minimum capacity 8 -> 12
        good, _ = w.run_reserve(IMAGE, FAM, 0, 0x4444_0000, 0, 1, 1, 1)
        bad, _ = w.run_reserve(patched, FAM, 0, 0x4444_0000, 0, 1, 1, 1)
        self.assertEqual(good[1], 8)
        self.assertEqual(bad[1], 12)

    def test_patched_image_is_local(self):
        w.PatchedImage(IMAGE, {0x25e9f18 + 4: 0x03}).read(0x25e9f18, 8)
        self.assertEqual(IMAGE.read(0x25e9f18 + 4, 1), b'\x01')

    def test_unmodelled_instruction_rejected(self):
        with self.assertRaises(w.Reject):
            w.decode(IMAGE, 0x241cfa8)


class Packet(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = w.build(DATA)
        cls.files = w.render(cls.result)

    def test_all_cases_match_and_all_controls_caught(self):
        s = self.result['summary']
        self.assertTrue(s['reconstruction_matches_all'])
        self.assertTrue(s['all_negative_controls_caught'])
        self.assertGreaterEqual(s['cases'], 10000)
        self.assertGreaterEqual(s['negative_controls'], 30)
        self.assertEqual(s['instructions_covered'], s['instructions_total'])

    def test_every_negative_control_differs(self):
        for family, kind, name, differing, total in self.result['negatives']:
            self.assertGreater(differing, 0, name)
            self.assertGreater(total, 0, name)

    def test_measure_matches_summary(self):
        measure = json.loads(self.files['measure.json'])
        s = self.result['summary']
        self.assertEqual(measure, dict(cases=s['cases'], negative_controls=s['negative_controls'],
                                       negative_detected=s['negative_detected']))

    def test_render_is_deterministic_and_ascii(self):
        again = w.render(self.result)
        self.assertEqual(again, self.files)
        for name, text in self.files.items():
            text.encode('ascii')

    def test_main_writes_every_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'o'
            self.assertEqual(w.main(['--out', str(out)]), 0)
            names = sorted(p.name for p in out.iterdir())
            self.assertEqual(names, sorted(self.files))
            for name, text in self.files.items():
                self.assertEqual((out / name).read_text(), text)

    def test_committed_packet_matches_if_present(self):
        packet = ROOT / 'research/work-items/action-wire-vote-weight-writer-115'
        if not packet.exists():
            return
        for name, text in self.files.items():
            self.assertEqual((packet / name).read_text(), text, name)
        manifest = (packet / 'MANIFEST.sha256').read_text().splitlines()
        listed = {line.split('  ')[1]: line.split('  ')[0] for line in manifest}
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((packet / name).read_bytes()).hexdigest(), digest, name)


# ---- exact-record tests (appended) ----
try:
    codec
except NameError:
    codec = w


class ExactRecordTests(unittest.TestCase):
    def _img(self):
        img = codec.Image.__new__(codec.Image)
        img.data = b'\x00' * 0x100
        img.secs = [{'type': 1, 'name': '.text', 'address': 0x1000, 'size': 0x100, 'offset': 0}]
        img.rela = {'type': 4, 'name': '.rela.dyn', 'address': 0x2000, 'size': 24, 'offset': 0}
        img.cache = {}
        return img

    def test_weight_writer_records(self):
        cases = {0: '00', 127: '7f', 128: 'cc80', 255: 'ccff', 256: 'cd0100', 65535: 'cdffff',
                 65536: 'ce00010000', (1 << 32) - 1: 'ceffffffff', 1 << 32: 'cf0000000100000000',
                 codec.MASK: 'cfffffffffffffffff'}
        for value, expected in cases.items():
            self.assertEqual(codec.recon_writer(value, 64, 0)[1], expected, value)
            self.assertEqual(codec.uint_plan(value)[1].hex(), expected[-2 * len(codec.uint_plan(value)[1]):], value)
        with self.assertRaises(ValueError):
            codec.recon_writer(1 << 64, 8, 0)
        with self.assertRaises(ValueError):
            codec.recon_writer(-1, 8, 0)
        for bad in (True, 1.5, '5', None):
            with self.assertRaises(codec.Reject):
                codec.recon_writer(bad, 64, 0)
            with self.assertRaises(codec.Reject):
                codec.uint_plan(bad)
        for kw in (dict(th=[0x80, 0x100, 0x10000, 1 << 32]), dict(th=(0x80, 256.0, 0x10000, 1 << 32)),
                   dict(th=(0x80,)), dict(th=(0x80, 0x1000, 0x10000, 1 << 32)),
                   dict(marks=[0xcc, 0xcd, 0xce, 0xcf]), dict(marks=(True, 0xcd, 0xce, 0xcf)),
                   dict(marks=(256, 0xcd, 0xce, 0xcf)), dict(big='yes')):
            with self.assertRaises(codec.Reject):
                codec.uint_plan(500, **kw)
        for args, kw in (((5, True, 0), {}), ((5, 1.5, 0), {}), ((5, 64, -1), {}), ((5, 3, 3), dict(fail='x')),
                         ((5, 64, 0), dict(plan=lambda v: (None, [5]))), ((5, 64, 0), dict(plan=lambda v: (300, b'\x05'))),
                         ((5, 64, 0), dict(plan=lambda v: (None, b'\x05\x06'))), ((5, 64, 0), dict(plan=lambda v: (0xcc, b'\x01\x02\x03'))),
                         ((300, 64, 0), dict(plan=lambda v: (0xcd, b'\x01'))), ((5, 64, 0), dict(plan=lambda v: (0xcc, b'\x06'))),
                         ((200, 64, 0), dict(plan=lambda v: (None, b'\xc8'))), ((5, 64, 0), dict(plan=lambda v: (0x99, b'\x05'))),
                         ((5, 64, 0), dict(skip_reserve='x')),
                         ((5, 64, 0), dict(reserve_extra=True)), ((5, 64, 0), dict(reserve_extra=-1)),
                         ((5, 64, 0), dict(bogus_option=1))):
            with self.assertRaises(codec.Reject):
                codec.recon_writer(*args, **kw)
        v = codec.Vec(64, 0)
        codec.put(v, b'\x05')
        self.assertEqual(bytes(v.data), b'\x05')
        for bad in (bytearray(b'\x05'), [5], 'ab', None):
            with self.assertRaises(codec.Reject):
                codec.put(codec.Vec(64, 0), bad)
        with self.assertRaises(codec.Reject):
            codec.Vec(True, 0)
        with self.assertRaises(codec.Reject):
            codec.reserve(codec.Vec(3, 3), True)

    def test_vote_record_records(self):
        self.assertEqual(bytes.fromhex(codec.recon_record(1, 0, 5, 64, 0)[1]), b'\x82\xa6choice\xa3yes\xa6weight\x05')
        self.assertEqual(bytes.fromhex(codec.recon_record(0, 1, 300, 64, 0)[1]), b'\x92\xa2no\xcd\x01\x2c')
        self.assertEqual(bytes.fromhex(codec.recon_record(2, 0, 5, 64, 0)[1]), b'\xb2\xa6choice\xa3yes\x05')
        self.assertEqual(bytes.fromhex(codec.recon_record(0, 77, 1 << 40, 64, 0)[1]),
                         b'\x92\xa7abstain\xcf\x00\x00\x01\x00\x00\x00\x00\x00')
        got = codec.recon_record(0, 0, 9, 64, 0, status=(1, 0x55))
        self.assertEqual(got[5][:48], (codec.BORROWED.to_bytes(8, 'little') + (1).to_bytes(8, 'little')
                                       + (0x55).to_bytes(8, 'little')).hex())
        with self.assertRaises(ValueError):
            codec.recon_record(0, 256, 1, 8, 0)
        with self.assertRaises(ValueError):
            codec.recon_record(0, 0, -1, 8, 0)
        with self.assertRaises(ValueError):
            codec.recon_record(0, 5, 5, 64, 0, strict_tag=True)
        for args, kw in (((True, 0, 5, 64, 0), {}), ((1.0, 0, 5, 64, 0), {}), ((0, True, 5, 64, 0), {}),
                         ((0, 1.5, 5, 64, 0), {}), ((0, 0, True, 64, 0), {}), ((0, 0, 2.5, 64, 0), {}),
                         ((0, 0, '5', 64, 0), {}), ((0, 0, 5, '64', 0), {}),
                         ((0, 0, 9, 64, 0), dict(status=[1, 0x55])), ((0, 0, 9, 64, 0), dict(status=(True, 0x55))),
                         ((0, 0, 9, 64, 0), dict(status=(1,))), ((0, 0, 9, 64, 0), dict(status=(-1, 0))),
                         ((0, 0, 5, 64, 0), dict(names=[b'yes', b'no', b'abstain'])),
                         ((0, 0, 5, 64, 0), dict(names=('yes', b'no', b'abstain'))),
                         ((0, 2, 5, 64, 0), dict(names=(b'yes',))),
                         ((0, 0, 5, 64, 0), dict(names=(b'y' * 40, b'no', b'abstain'))),
                         ((0, 0, 5, 64, 0), dict(names=(bytearray(b'yes'), b'no', b'abstain'))),
                         ((0, 0, 5, 64, 0), dict(header=lambda f: 300)),
                         ((0, 0, 5, 64, 0), dict(header=lambda f: True)),
                         ((1, 0, 5, 64, 0), dict(choice_key=lambda f: 1)),
                         ((1, 0, 5, 64, 0), dict(weight_key=lambda f: 'yes')),
                         ((0, 5, 5, 64, 0), dict(strict_tag='x'))):
            with self.assertRaises(codec.Reject):
                codec.recon_record(*args, **kw)

    def test_reserve_records(self):
        self.assertEqual(codec.recon_reserve_call(0, 0x100, 0, 1, 1, 1)[1], 8)
        self.assertEqual(codec.recon_reserve_call(0, 0x100, 0, 1, 1, 2)[1], 4)
        self.assertEqual(codec.recon_reserve_call(0, 0x100, 0, 1, 1, 0x401)[1], 1)
        self.assertEqual(codec.recon_reserve_call(100, 0x100, 0, 1, 1, 1)[1], 200)
        self.assertEqual(codec.recon_reserve_call(1 << 63, 0x100, 0, 1, 1, 1)[1], 8)
        self.assertEqual(codec.recon_reserve_call(8, 0x100, codec.MASK, 1, 1, 1), ('abort', 0, codec.MASK))
        self.assertEqual(codec.recon_reserve_call(8, 0x100, 8, 1, 1, 1, fail=True), ('abort', codec.ERR1, codec.ERR2))
        self.assertEqual(codec.recon_writer(5, 3, 3)[6], ((3, 1),))
        self.assertEqual(codec.recon_writer(5, 4, 3)[6], ())
        for args, kw in (((0, 0x100, 0, 1, 1, True), {}), ((0, 0x100, 0, 1, 1, 1.5), {}),
                         ((-1, 0x100, 0, 1, 1, 1), {}), ((1.5, 0x100, 0, 1, 1, 1), {}),
                         ((0, 0x100, 0, 1, 'x', 1), {}), ((0, -1, 0, 1, 1, 1), {}),
                         ((8, 0x100, 8, 1, 1, 1), dict(fail=1)), ((0, 0x100, 0, 1, 1, 1), dict(min_one=True)),
                         ((100, 0x100, 0, 1, 1, 1), dict(doubling='x')), ((0, 0x100, 0, 1, 1, 1), dict(small_edge=1.5)),
                         ((0, 0x100, 0, 1, 1, 1), dict(bogus_option=1))):
            with self.assertRaises(codec.Reject):
                codec.recon_reserve_call(*args, **kw)
        head = (2).to_bytes(8, 'little') + bytes([0, 5])
        self.assertEqual(codec.finish_obs(codec.Vec(64, 0), head)[5][:20], head.hex())
        for bad in ([2, 0], bytearray(head), b'\x02' * 30, 'x'):
            with self.assertRaises(codec.Reject):
                codec.finish_obs(codec.Vec(64, 0), bad)

    def test_machine_records(self):
        img = self._img()
        m = codec.Machine(img, {})
        for w in (1, 2, 4, 8, 16):
            val = (1 << (8 * w)) - 1
            m.store(0x10000000, val, w)
            self.assertEqual(m.load(0x10000000, w), val)
        m.regs[1] = codec.MASK
        m.put(('reg', 1), 0x1234, 2)
        self.assertEqual(m.regs[1], (codec.MASK ^ 0xffff) | 0x1234)
        self.assertEqual(m.get(('reg', 1), 2), 0x1234)
        m.put(('reg', 1), codec.MASK, 4)
        self.assertEqual(m.regs[1], 0xffffffff)
        self.assertEqual(m.ea(('mem', None, None, 1, 0x5000, True)), 0x5000)
        m.setflags(256, 1)
        self.assertTrue(m.zf)
        m.setflags(0, 8, cf=True)
        self.assertTrue(m.cc(2))
        self.assertEqual(codec.u64(-1), codec.MASK)
        self.assertEqual(codec.sx(0x80, 8), -128)
        before = dict(m.mem)
        regs_before = dict(m.regs)
        for addr, value, n in ((0x10000000, -1, 1), (0x10000000, 256, 1), (0x10000000, True, 1),
                               (0x10000000, 1.5, 1), (0x10000000, 5, 3), (0x10000000, 5, 0),
                               (268435456.0, 5, 1), (True, 5, 1)):
            with self.assertRaises(codec.Reject):
                m.store(addr, value, n)
        self.assertEqual(m.mem, before)
        for rm, value, size in ((('reg', True), 7, 8), (('bogus', 1), 7, 8), (['reg', 1], 7, 8),
                                (('reg', 2), -1, 8), (('reg', 2), 7, 3), (('reg', 16), 7, 8)):
            with self.assertRaises(codec.Reject):
                m.put(rm, value, size)
        self.assertEqual(m.regs, regs_before)
        with self.assertRaises(codec.Reject):
            m.get(('reg', 16), 8)
        m.regs[3] = -5
        with self.assertRaises(codec.Reject):
            m.get(('reg', 3), 8)
        m.regs[3] = 0
        for rm in (('reg', 1), ('mem', 1, None, 3, 0, False), ('mem', True, None, 1, 0, False),
                   ('mem', 1, None, 1, 1.5, False), ('mem', None, None, 1, 0x5000, 'x')):
            with self.assertRaises(codec.Reject):
                m.ea(rm)
        with self.assertRaises(codec.Reject):
            m.setflags(0, 3, cf=True)
        with self.assertRaises(codec.Reject):
            m.setflags(0, 8, cf=5)
        with self.assertRaises(codec.Reject):
            m.setflags(-1, 8)
        with self.assertRaises(codec.Reject):
            m.cc(4.0)
        with self.assertRaises(codec.Reject):
            m.load(0x10000000, -1)
        m.mem[0x10000000] = True
        with self.assertRaises(codec.Reject):
            m.load(0x10000000, 1)
        del m.mem[0x10000000]
        with self.assertRaises(codec.Reject):
            m.run(0x1000, limit=True)
        with self.assertRaises(codec.Reject):
            m.run(4096.0)
        with self.assertRaises(codec.Reject):
            codec.Machine(object(), {})
        with self.assertRaises(codec.Reject):
            codec.Machine(img, [])
        with self.assertRaises(codec.Reject):
            codec.Machine(img, {0x1000: 42})
        for bad in ('abc', bytearray(b'\x00' * 8), [0] * 8, None):
            with self.assertRaises(codec.Reject):
                codec.Image(bad)
        with self.assertRaises(codec.Reject):
            img.section_of(4096.0)
        with self.assertRaises(codec.Reject):
            img.read(0x1000, -1)
        with self.assertRaises(codec.Reject):
            codec.decode(img, 4096.0)
        self.assertEqual(codec.PatchedImage(img, {0x1000: 0xcc}).read(0x1000, 1), b'\xcc')
        with self.assertRaises(codec.Reject):
            codec.PatchedImage(img, {0x1000: True})
        with self.assertRaises(codec.Reject):
            codec.u64(True)
        with self.assertRaises(codec.Reject):
            codec.sx(5, 3)

    def test_env_and_output_records(self):
        img = self._img()
        env = codec.Env(img, codec.FAMILIES[0])
        m = codec.new_machine(img, env, 64, 3, 1)
        self.assertEqual(m.load(codec.VEC_BASE, 8), 64)
        self.assertEqual(m.mem[codec.VEC_BASE + 0x1b], 1)
        obs = codec.obs_of(m, env, 3)
        self.assertEqual(obs[0], 'ok')
        self.assertEqual(codec.verdict(obs, obs), 'match')
        self.assertEqual(codec.verdict(obs, codec.recon_writer(5, 64, 3)), 'MISMATCH')
        for fam in ((1, 2, 3, 4), list(codec.FAMILIES[0]), None):
            with self.assertRaises(codec.Reject):
                codec.Env(img, fam)
        with self.assertRaises(codec.Reject):
            codec.Env(img, codec.FAMILIES[0], fail_alloc=1)
        with self.assertRaises(codec.Reject):
            codec.Env(img, codec.FAMILIES[0], writer=42)
        with self.assertRaises(codec.Reject):
            codec.new_machine(img, env, 64, 0, -1)
        with self.assertRaises(codec.Reject):
            codec.new_machine(img, env, 64, 0, 256)
        with self.assertRaises(codec.Reject):
            codec.new_machine(img, env, True, 0)
        with self.assertRaises(codec.Reject):
            codec.run_writer(img, codec.FAMILIES[0], -1, 64, 0)
        with self.assertRaises(codec.Reject):
            codec.run_record(img, codec.FAMILIES[0], 256, 0, 5, 64, 0)
        with self.assertRaises(codec.Reject):
            codec.run_record(img, codec.FAMILIES[0], 0, 0, 5, 64, 0, status=[1, 2])
        with self.assertRaises(codec.Reject):
            codec.obs_of(m, env, 0.0)
        with self.assertRaises(codec.Reject):
            codec.verdict(('ok',), ('ok',))
        with self.assertRaises(codec.Reject):
            codec.verdict(['ok'], ['ok'])
        with self.assertRaises(codec.Reject):
            codec.detected(42)
        with self.assertRaises(codec.Reject):
            codec.Abort(True, 0)
        with self.assertRaises(codec.Reject):
            next(codec.lcg(1, 1.5))
        with self.assertRaises(codec.Reject):
            codec.require_start({0x241cb90: {'start': 0x241cb90}}, 37898768.0)
        self.assertEqual(codec.tsv(('a', 'b'), [('x', 1)]), 'a\tb\nx\t1\n')
        with self.assertRaises(codec.Reject):
            codec.tsv('ab', [('x', 'y')])
        result = dict(functions=[dict(family=1, role='uint_writer', entry='0x1', fde_end='0x2', fde_bytes=1,
                                      instructions=1, lsda='none', sha256='ab')],
                      instructions=[(1, 'uint_writer', '0x1', 1, '00', 'mov', '')], callees=[(1, '0x1', '0x2')],
                      samples=[('uint_writer', 1, '0', 'ok', '00', 1, 'match')],
                      negatives=[('wrong reconstruction', 'uint_writer', 'x', 1, 1)],
                      coverage=[(1, 'uint_writer', '0x1', 1, 1)],
                      summary=dict(cases=1, matches=1,
                                   per_kind={k: dict(cases=1, matches=1, aborts=0) for k in codec.KINDS},
                                   negative_controls=1, negative_detected=1, all_negative_controls_caught=True,
                                   reconstruction_matches_all=True, instructions_covered=1, instructions_total=1))
        self.assertEqual(sorted(codec.render(result)),
                         ['callees.tsv', 'case-samples.tsv', 'coverage.tsv', 'functions.tsv', 'instructions.tsv',
                          'measure.json', 'negative-controls.tsv', 'summary.json'])
        with self.assertRaises(codec.Reject):
            codec.render({'functions': []})
        # every wrong reconstruction still diverges from the unmutated model
        for kind, muts in codec.MUTANTS.items():
            gen, run, recon = codec.KINDS[kind]
            sampled = list(gen())
            for name, kw in muts:
                def outcome(p, kw=kw):
                    try:
                        return recon(p, **kw)
                    except Exception as exc:  # noqa: BLE001 - a refusal is a divergence here
                        return (type(exc).__name__, str(exc))
                self.assertTrue(any(outcome(p) != recon(p) for p in sampled), (kind, name))


if __name__ == '__main__':
    unittest.main()
