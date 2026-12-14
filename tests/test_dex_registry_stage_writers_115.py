import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import dex_registry_stage_writers_115 as tool  # noqa: E402
import fde_extents  # noqa: E402

FOLDER = ROOT / 'research/work-items/dex-registry-stage-writers-115'


class Fixture:
    data = None
    image = None
    by_start = None
    rows = None


def load_fixture():
    cls = Fixture
    if cls.data is None:
        cls.data = tool.TARGET.read_bytes()
        cls.image = tool.Image(cls.data)
        _, recs, _ = fde_extents.fde_extents(cls.data)
        cls.by_start = dict((r['start'], r) for r in recs)
        tool.derive_stage(cls.image, cls.by_start)
        cls.rows = list(tool.gen_cases())
    return cls


class StageWriterTests(unittest.TestCase):
    def setUp(self):
        self.fx = load_fixture()

    def sample(self, fam, count, step=1):
        out = []
        for n, row in enumerate(r for r in self.fx.rows if r[0] == fam):
            if n % step == 0:
                out.append(row)
                if len(out) >= count:
                    break
        return out

    def check_rows(self, rows, bad=None):
        cover = set()
        for fam, ci, case in rows:
            got, exp, _ = tool.run_case(self.fx.image, cover, ci, case, bad)
            self.assertIsNone(tool.compare2(got, exp), (fam, ci, case))

    def test_every_body_decodes_to_its_unwind_extent(self):
        total = 0
        for cp in tool.COPIES:
            for key in tool.BODY_KEYS:
                ent = cp[key]
                rows = tool.linear(self.fx.image, ent, self.fx.by_start[ent]['end'])
                self.assertGreater(len(rows), 20)
                total += len(rows)
        self.assertEqual(total, 5632)

    def test_roles_follow_call_order(self):
        c1, c2, c3 = tool.COPIES
        self.assertEqual((c1['key'], c1['val'], c1['end'], c1['elem']), (0x2296160, 0x2296fa0, 0x22999e0, 0x22927f0))
        self.assertEqual((c1['uint'], c1['binhdr'], c1['tup'], c1['variant'], c1['setw']),
                         (0x25e9f10, 0x25e80c0, 0x2299050, 0x2bc7610, 0x2228ba0))
        self.assertEqual((c3['key'], c3['val']), (0x53206b0, 0x5320130))
        self.assertEqual((c2['uint'], c2['tup']), (0x3d51450, 0x41d3d00))
        self.assertEqual(c3['setw'], 0x52808c0)

    def test_unsigned_integer_wire_table(self):
        table = ((0, b'\x00'), (0x7f, b'\x7f'), (0x80, b'\xcc\x80'), (0xff, b'\xcc\xff'), (0x100, b'\xcd\x01\x00'),
                 (0xffff, b'\xcd\xff\xff'), (0x10000, b'\xce\x00\x01\x00\x00'),
                 (0xffffffff, b'\xce\xff\xff\xff\xff'), (1 << 32, b'\xcf\x00\x00\x00\x01\x00\x00\x00\x00'))
        for v, wire in table:
            vec = tool.Vec(64, b'')
            tool.m_uint(vec, v, [])
            self.assertEqual(bytes(vec.buf), wire)
        for ci in range(3):
            for v, wire in table:
                case = dict(fam='uint', mode='real', seed=1, value=v, writer=(64, b'', 0, 0, 0))
                got, exp, _ = tool.run_case(self.fx.image, set(), ci, case)
                self.assertEqual(got['data'], wire)
                self.assertIsNone(tool.compare2(got, exp))

    def test_binary_header_wire_table(self):
        table = ((0, b'\xc4\x00'), (255, b'\xc4\xff'), (256, b'\xc5\x01\x00'), (0xffff, b'\xc5\xff\xff'),
                 (0x10000, b'\xc6\x00\x01\x00\x00'))
        for ci in range(3):
            for n, wire in table:
                case = dict(fam='binhdr', mode='real', seed=1, value=n, writer=(64, b'', 0, 0, 0))
                got, exp, _ = tool.run_case(self.fx.image, set(), ci, case)
                self.assertEqual(got['data'], wire)

    def test_buffered_key_flushes_header_bytes_and_free(self):
        for ci in range(3):
            st = dict(cap=8, buf=bytes([1, 0x90]), hint=2)
            case = dict(fam='key', mode='real', seed=1, value=300, writer=(64, b'', 0, 0, 0), state=st)
            got, exp, _ = tool.run_case(self.fx.image, set(), ci, case)
            self.assertEqual(got['data'], b'\x92\x01\xcc\x90\xcd\x01\x2c')
            self.assertEqual(got['log'], [('dealloc', 8)])
            self.assertEqual(got['stcap'], tool.NICHE)
            self.assertIsNone(tool.compare2(got, exp))

    def test_end_stage_picks_array_or_binary_header(self):
        for ci in range(3):
            for buf, hint, wire in ((b'\x01\x02', 2, b'\x92\x01\x02'), (b'\x01\x80', 2, b'\xc4\x02\x01\x80'),
                                    (b'\x01\x02', 16, b'\xc4\x10\x01\x02')):
                st = dict(cap=4, buf=buf, hint=hint)
                case = dict(fam='end', mode='real', seed=1, writer=(64, b'', 0, 0, 0), state=st)
                got, exp, _ = tool.run_case(self.fx.image, set(), ci, case)
                self.assertEqual(got['data'], wire)
                self.assertEqual(got['log'], [('memcpy', 2), ('dealloc', 4)])
                self.assertIsNone(tool.compare2(got, exp))

    def test_map_entries_are_pairs_of_integers(self):
        for ci in range(3):
            case = dict(fam='map', kind='map', mode='real', seed=5, iter=('slices', 2, 1), writer=(64, b'', 1, 0, 0))
            got, exp, _ = tool.run_case(self.fx.image, set(), ci, case)
            self.assertIsNone(tool.compare2(got, exp))
            self.assertEqual(got['data'][:2], b'\x93\x92')
            self.assertEqual(got['out'][0], tool.OK_WORD)

    def test_integer_writer_matches_reconstruction(self):
        self.check_rows(self.sample('uint', 200, 3) + self.sample('binhdr', 100, 3))

    def test_key_value_tuple_end_match_reconstruction(self):
        rows = self.sample('key', 80, 3) + self.sample('val', 80, 3) + self.sample('tup', 100, 3) + \
            self.sample('end', 120, 3)
        self.check_rows(rows)

    def test_element_writer_and_loops_match_reconstruction(self):
        self.check_rows(self.sample('elem', 150, 3) + self.sample('map', 100, 5) + self.sample('seq', 100, 5))

    def test_wire_decoder_reads_arrays_and_integers(self):
        self.assertEqual(tool.decode_wire(bytes([0x92, 0x05, 0xcc, 0x90])), [5, 0x90])
        self.assertEqual(tool.decode_wire(b'\x91\xcd\x01\x00'), [256])
        self.assertEqual(tool.decode_wire(b'\xdc\x00\x11' + b'\x01' * 17), [1] * 17)
        for bad in (b'\xc1', b'\x92\x01', b'\x01\x02'):
            with self.assertRaises((ValueError, IndexError)):
                tool.decode_wire(bad)

    def test_map_output_decodes_to_the_given_pairs(self):
        for ci in range(3):
            case = dict(fam='map', mode='real', seed=9, iter=('slices', 3, 2), writer=(0, b'', 2, 0, 0))
            got, exp, _ = tool.run_case(self.fx.image, set(), ci, case)
            self.assertIsNone(tool.compare2(got, exp))
            self.assertEqual(len(got['sem']), 5)
            self.assertTrue(all(len(pair) == 2 for pair in got['sem']))
            self.assertEqual(got['sem'], exp['sem'])

    def test_wrapper_feeds_the_element_loop(self):
        for ci in range(3):
            ring = dict(fam='wseq', seed=3, mode='real', writer=(0, b'', 1, 0, 0),
                        container=dict(kind='ring', cap=4, head=3, len=3))
            got, exp, _ = tool.run_case(self.fx.image, set(), ci, ring)
            self.assertIsNone(tool.compare2(got, exp))
            self.assertEqual(got['data'][:1], b'\x93')
            self.assertEqual([ev[0] for ev in got['log'] if ev[0] in ('variant', 'set')], ['variant', 'set'] * 3)
            tree = dict(fam='wseq', seed=4, mode='real', writer=(0, b'', 1, 0, 0),
                        container=dict(kind='tree', height=1, maxlen=3, lenmod=0))
            got, exp, _ = tool.run_case(self.fx.image, set(), ci, tree)
            self.assertIsNone(tool.compare2(got, exp))

    def test_failing_leaf_writer_words_propagate(self):
        niche = tool.NICHE
        for ci in range(3):
            e = tool.err_words2('uint', 0)
            case = dict(fam='key', mode='stub', seed=1, value=7, writer=(64, b'', 0, 0, 0),
                        state=dict(cap=niche, buf=b'', hint=2), plan=('uint', 0))
            got, exp, _ = tool.run_case(self.fx.image, set(), ci, case)
            self.assertEqual(got['out'], (niche, e[0], e[1]))
            self.assertEqual(got['log'], [('uint', 7)])
            self.assertIsNone(tool.compare2(got, exp))
            e = tool.err_words2('hdr', 0)
            case = dict(fam='end', mode='stub', seed=1, writer=(64, b'', 0, 0, 0),
                        state=dict(cap=4, buf=b'\x01', hint=3), plan=('hdr', 0))
            got, exp, _ = tool.run_case(self.fx.image, set(), ci, case)
            self.assertEqual(got['out'], (niche, e[0], e[1]))
            self.assertEqual(got['log'], [('hdr', 3), ('dealloc', 4)])
            self.assertIsNone(tool.compare2(got, exp))

    def test_tuple_and_element_error_paths(self):
        for ci in range(3):
            e = tool.err_words2('set', 0)
            case = dict(fam='tup', mode='real', seed=1, item3=(1, 2, 3), writer=(64, b'', 0, 0, 0),
                        state=dict(cap=tool.NICHE, buf=b'', hint=2), plan=('set', 0))
            got, exp, _ = tool.run_case(self.fx.image, set(), ci, case)
            self.assertEqual(got['out'], e)
            self.assertIsNone(tool.compare2(got, exp))
            e = tool.err_words2('hdr', 0)
            case = dict(fam='elem', mode='stub', seed=1, tag=5, item3=(1, 2, 3), writer=(64, b'', 2, 0, 0),
                        state=None, plan=('hdr', 0))
            got, exp, _ = tool.run_case(self.fx.image, set(), ci, case)
            self.assertEqual(got['out'], (tool.NICHE, e[0], e[1]))
            self.assertEqual(got['log'], [('hdr', 2)])
            self.assertIsNone(tool.compare2(got, exp))

    def test_wrapper_family_matches_reconstruction(self):
        self.check_rows(self.sample('wseq', 120, 4))

    def test_wrong_reconstructions_are_caught(self):
        for name in ('uint_le', 'flush_reverse', 'end_ascii_any', 'entry_swap', 'elem_flag2_push', 'bin_limit'):
            self.assertIsNotNone(tool.run_control(self.fx.image, set(), None, name), name)

    def test_byte_corruptions_are_caught(self):
        for name, ci, key, mn, pred, from_end, new in tool.BYTE_CONTROLS[::4]:
            patch = tool.find_patch(self.fx.image, self.fx.by_start, tool.COPIES[ci], key, mn, pred, from_end, new)
            self.assertIsNotNone(tool.run_control(self.fx.image, set(), patch), name)

    def test_out_of_range_inputs_are_refused(self):
        with self.assertRaises(tool.Reject):
            tool.check_input(b'not the capture')
        with self.assertRaises(tool.Reject):
            self.fx.image.read(1, 4)
        ent = tool.COPIES[1]['uint']
        with self.assertRaises(tool.Reject):
            tool.linear(self.fx.image, ent, self.fx.by_start[ent]['end'] - 2)
        rows = tool.range_controls(self.fx.image, self.fx.by_start)
        self.assertEqual([r[1] for r in rows], [1] * 5)

    def test_committed_evidence_is_consistent(self):
        summary = json.loads((FOLDER / 'summary.json').read_text())
        measure = json.loads((FOLDER / 'measure.json').read_text())
        self.assertEqual(summary['mismatches'], 0)
        self.assertEqual(summary['cases'], measure['cases'])
        self.assertEqual(summary['cases'], len(self.fx.rows))
        self.assertGreaterEqual(measure['cases'], 10000)
        self.assertGreaterEqual(measure['negative_controls'], 30)
        self.assertEqual(measure['negative_detected'], measure['negative_controls'])
        self.assertEqual(sum(summary['case_families'].values()), summary['cases'])
        rows = (FOLDER / 'functions.tsv').read_text().splitlines()[1:]
        self.assertEqual(len(rows), 54)
        self.assertEqual(sum(int(r.split('\t')[5]) for r in rows), summary['instructions'])

    def test_unexecuted_rows_are_listed_and_all_in_new_bodies(self):
        summary = json.loads((FOLDER / 'summary.json').read_text())
        rows = (FOLDER / 'unexecuted.tsv').read_text().splitlines()[1:]
        self.assertEqual(len(rows), summary['unexecuted_new_instructions'])
        self.assertEqual(set(r.split('\t')[0] for r in rows), {'end stage', 'sequence element writer'})


class HardcodedCopiesTests(unittest.TestCase):
    """The hardcoded COPIES table must agree with the committed stage-roles evidence.

    `derive_stage` overwrites key/val/end from the binary at fixture load, so a
    swap in the hardcoded table is invisible whenever the binary is present.
    This test pins the table itself to stage-roles.tsv and needs no binary.
    """

    def test_hardcoded_copies_match_stage_roles(self):
        roles = {}
        for line in (FOLDER / 'stage-roles.tsv').read_text().splitlines()[1:]:
            copy, role, entry, _derivation = line.split('\t')
            roles[(int(copy), role)] = int(entry, 16)
        for cp in tool.COPIES:
            for stage in ('key', 'val', 'end', 'elem'):
                self.assertEqual(cp[stage], roles[(cp['copy'], stage)],
                                 (cp['copy'], stage))



class ExactRecordTests(unittest.TestCase):
    """Malformed records are refused before any mutation (no capture fixture needed)."""

    def refused(self, fn):
        with self.assertRaises(tool.Reject):
            fn()

    def test_exact_uint_and_binhdr_refused(self):
        for bad_v in (True, 1.0, -1, 1 << 64):
            vec, log = tool.Vec(64, b''), []
            self.refused(lambda: tool.m_uint(vec, bad_v, log))
            self.assertEqual((bytes(vec.buf), log, vec.cap), (b'', [], 64))
        for bad_n in (True, 2.0, -1, 1 << 32):
            vec, log = tool.Vec(64, b''), []
            self.refused(lambda: tool.m_binhdr(vec, bad_n, log))
            self.assertEqual((bytes(vec.buf), log), (b'', []))
            vec, log = tool.Vec(64, b''), []
            self.refused(lambda: tool.m_header(vec, bad_n, log))
            self.assertEqual((bytes(vec.buf), log), (b'', []))
        vec, log = tool.Vec(64, b''), []
        self.assertEqual(tool.m_uint(vec, 0x1234, log), (0xcd, None))
        self.assertEqual(bytes(vec.buf), b'\xcd\x12\x34')
        vec, log = tool.Vec(64, b''), []
        self.assertEqual(tool.m_binhdr(vec, 0x10000, log), 0xc6)
        self.assertEqual(bytes(vec.buf), b'\xc6\x00\x01\x00\x00')

    def test_exact_sink_records_refused(self):
        vec, log = tool.Vec(64, b''), []
        self.refused(lambda: tool.Sink('bogus', vec, None, log, None))
        self.refused(lambda: tool.Sink('real', vec, ('uint', True), log, None))
        sink = tool.Sink('real', vec, None, log, None)
        self.refused(lambda: sink.hdr(1 << 32))
        self.refused(lambda: sink.binhdr(-1))
        self.refused(lambda: sink.uint(1.5))
        self.refused(lambda: sink.role('variant', (1, True)))
        self.assertEqual((bytes(vec.buf), log, sink.count), (b'', [], {}))
        self.assertIsNone(sink.uint(5))
        self.assertEqual(bytes(vec.buf), b'\x05')
        stub_vec, stub_log = tool.Vec(64, b''), []
        stub = tool.Sink('stub', stub_vec, ('uint', 0), stub_log, None)
        self.assertEqual(stub.uint(7), tool.err_words2('uint', 0))
        self.assertEqual(stub_log, [('uint', 7)])
        self.refused(lambda: tool.err_words2('bogus', 0))
        self.refused(lambda: tool.err_words2('uint', -1))

    def test_exact_state_and_flush_refused_before_mutation(self):
        for bad_st in (dict(cap=8, buf=[97, 300], hint=2), dict(cap=8, buf=b'a', hint=2.0),
                       dict(cap=8), dict(cap=1, buf=b'ab', hint=2), dict(cap=-1, buf=b'', hint=2),
                       dict(cap=8, buf=b'a', hint=2, extra=1)):
            vec, log = tool.Vec(64, b''), []
            sink = tool.Sink('real', vec, None, log, None)
            st = dict(bad_st)
            self.refused(lambda: tool.m_flush(sink, st, log))
            self.assertEqual((bytes(vec.buf), log, st), (b'', [], bad_st))
        vec, log = tool.Vec(64, b''), []
        sink = tool.Sink('real', vec, None, log, None)
        st = dict(cap=8, buf=b'a', hint=2)
        self.refused(lambda: tool.m_key(sink, st, 1.5, log))
        self.assertEqual((bytes(vec.buf), log, st['cap']), (b'', [], 8))
        self.refused(lambda: tool.m_tup(sink, st, (1, 2), log))
        self.assertEqual((bytes(vec.buf), log), (b'', []))
        self.assertIsNone(tool.m_flush(sink, st, log))
        self.assertEqual(bytes(vec.buf), b'\x92a')
        self.assertEqual(log, [('dealloc', 8)])
        self.assertEqual(st['cap'], tool.NICHE)
        vec, log = tool.Vec(64, b''), []
        sink = tool.Sink('real', vec, None, log, None)
        st = dict(cap=4, buf=b'\x01\x80', hint=2)
        self.assertEqual(tool.m_end(sink, st, log), (tool.OK_WORD, None, None))
        self.assertEqual(bytes(vec.buf), b'\xc4\x02\x01\x80')

    def test_exact_loop2_and_entry2_refused(self):
        words = (1, 0, 0, 0, 0, 0, 0, 0, 1)
        cases = [
            ('bogus', words, 0, [(1, (2, 3, 4))]),
            ('seq', (1, 0, 0, 0, 0, 0, 0, 0, 2.0), 0, [(1, (2, 3, 4)), (5, (6, 7, 8))]),
            ('seq', words, 2.0, [(1, (2, 3, 4))]),
            ('seq', words, 0, [(256, (2, 3, 4))]),
            ('seq', words, 0, [(1, (2, 3, True))]),
            ('map', words, 0, [(5,)]),
            ('map', words, 0, [(5, 1.5)]),
            ('map', (2, 0, 17, 0, 0, 0, 0, 0, 0), 0, [(5, 6)]),
        ]
        for kind, w, flag, items in cases:
            vec = tool.Vec(64, b'')
            self.refused(lambda: tool.m_loop2(kind, w, vec, flag, items, None))
            self.assertEqual((bytes(vec.buf), vec.cap), (b'', 64), (kind, w, flag, items))
        vec = tool.Vec(64, b'')
        out, log, panic = tool.m_loop2('map', (1, 0, 0, 0, 0, 0, 0, 0, 2), vec, 2, [(5, 300), (7, 8)], None)
        self.assertEqual(out, (tool.OK_WORD, None, None))
        self.assertEqual(tool.decode_wire(bytes(vec.buf)), [[5, 300], [7, 8]])
        vec = tool.Vec(64, b'')
        out, log, panic = tool.m_loop2('seq', words, vec, 0, [(3, (4, 5, 6))], None)
        self.assertEqual(out, (tool.OK_WORD, None, None))
        self.assertEqual([r[0] for r in log], ['variant', 'set'])
        vec, log = tool.Vec(64, b''), []
        sink = tool.Sink('real', vec, None, log, None)
        self.refused(lambda: tool.m_entry2(sink, 0, (5,), log))
        self.assertEqual(bytes(vec.buf), b'')
        self.refused(lambda: tool.m_elem2(sink, 2.0, 7, (1, 2, 3), log))
        self.assertEqual(bytes(vec.buf), b'')

    def test_exact_container_records_refused(self):
        vec = tool.Vec(64, b'')
        self.refused(lambda: tool.m_loop('bogus', (2, 0, 64, 0, 0, 0, 0, 0, 0), vec, (0, 0, 0), [10, 11], None, None))
        self.assertEqual(bytes(vec.buf), b'')
        self.refused(lambda: tool.m_wrapper((4, tool.MASK - 10, 1, 2)))
        self.refused(lambda: tool.m_wrapper((4, 0x1000, 1, 99)))
        self.assertEqual(tool.m_wrapper((4, 0x1000, 3, 3))[1], 0x1000 + 3 * 32)
        self.refused(lambda: tool.err_words('bogus', 0))
        vec, log = tool.Vec(64, b''), []
        self.refused(lambda: tool.m_finish_tail(vec, 8, [97], 2, log))
        self.assertEqual((bytes(vec.buf), log), (b'', []))

    def test_exact_machine_and_compare2_verdicts(self):
        img = _FakeImage()
        m = tool.Machine(img, set(), {}, {}, set())
        self.refused(lambda: m.store(0x20000000, -1, 8))
        self.refused(lambda: m.load(0x20000000, True))
        self.refused(lambda: m.poke(0x20000000, 'ab'))
        self.refused(lambda: m.peek(0x20000000, 2))
        self.refused(lambda: m.cond(16))
        self.refused(lambda: m.alu('add', 1, 2, 3))
        m.store(0x20000000, 0x1122334455667788, 8)
        self.assertEqual(m.load(0x20000000, 8), 0x1122334455667788)
        self.refused(lambda: tool.write_writer(m, 8, b'ab', 2.0, 0, 0))
        self.refused(lambda: tool.setup_state(m, dict(cap=8, buf=b'a', hint=True)))
        got = dict(out=(1, 0, 0), cap=8, data=b'a', log=[('alloc', 8)], panic=None, ob=b'x', stcap=8, sem=[[5, 6]])
        exp = dict(out=(True, 0, 0), cap=8, data=bytearray(b'a'), log=[('alloc', True)], panic=None, ob=b'x', stcap=8, sem=[[5, 6]])
        self.assertIsNotNone(tool.compare2(got, exp))
        exp2 = dict(out=(1, 0, 0), cap=8, data=b'a', log=[('alloc', 8)], panic=None, ob=b'x', stcap=True, sem=[[5, True]])
        self.assertIsNotNone(tool.compare2(got, exp2))
        exp3 = dict(out=(1, None, None), cap=8, data=b'a', log=[('alloc', 8)], panic=None, ob=b'x', stcap=8, sem=[[5, 6]])
        self.assertIsNone(tool.compare2(got, exp3))
        with self.assertRaises(ValueError):
            tool.decode_wire('ab')

    def test_exact_case_records_and_flows(self):
        img = _FakeImage()
        case = dict(fam='binhdr', mode='real', seed=1, value=1 << 32, writer=(64, b'', 0, 0, 0))
        self.refused(lambda: tool.run_case(img, set(), 0, case))
        case = dict(fam='key', mode='real', seed=1, value=5, writer=(64, b'', 0, 0, 0),
                    state=dict(cap=8, buf=[97], hint=2))
        self.refused(lambda: tool.run_case(img, set(), 0, case))
        case = dict(fam='bogus', mode='real', seed=1, writer=(64, b'', 0, 0, 0))
        self.refused(lambda: tool.run_case(img, set(), 0, case))
        flows = 0
        per_fam = {}
        for fam, ci, gen_case in tool.gen_cases():
            if per_fam.get(fam, 0) >= 90:
                continue
            per_fam[fam] = per_fam.get(fam, 0) + 1
            if fam in ('map', 'seq'):
                tool._loop2_case_snapshot(gen_case)
                spec = gen_case['iter']
                elem = tool.MAP_ELEM if fam == 'map' else tool.SEQ_ELEM
                if spec[0] == 'slices':
                    words = (2, 0, spec[1] * elem, 0, spec[2] * elem, 0, 0, 0, 0)
                    n = spec[1] + spec[2]
                else:
                    n = 3
                    words = (1, 0, 0, 0, 1, 0, 0, 0, n)
                cap, data, flag, w18, w1a = gen_case['writer']
                vec = tool.Vec(cap, data)
                vals = [(i + 1, i + 2) for i in range(n)] if fam == 'map' else [(i % 24, (i, i + 1, i + 2)) for i in range(n)]
                out, log, panic = tool.m_loop2(fam, words, vec, flag, vals, gen_case.get('plan'), gen_case.get('bad'))
                self.assertTrue(out is None or (type(out) is tuple and len(out) == 3))
            elif fam == 'wseq':
                tool._wrap_case_snapshot(gen_case)
                c = gen_case['container']
                if c['kind'] == 'ring':
                    it = tool.m_wrapper((c['cap'], 0x28000000, c['head'], c['len']))
                    self.assertEqual(len(it), 9)
            else:
                tool._stage_case_snapshot(gen_case)
                cap, data, flag, w18, w1a = gen_case['writer']
                vec = tool.Vec(cap, data)
                log = []
                sink = tool.Sink(gen_case['mode'], vec, gen_case.get('plan'), log, gen_case.get('bad'))
                st = dict(gen_case['state']) if gen_case.get('state') is not None else None
                if fam == 'uint':
                    tool.m_uint(vec, gen_case['value'], log, gen_case.get('bad'))
                elif fam == 'binhdr':
                    tool.m_binhdr(vec, gen_case['value'], log, gen_case.get('bad'))
                elif fam in ('key', 'val'):
                    tool.m_key(sink, st, gen_case['value'], log, gen_case.get('bad'))
                elif fam == 'tup':
                    tool.m_tup(sink, st, gen_case['item3'], log, gen_case.get('bad'))
                elif fam == 'end':
                    tool.m_end(sink, st, log, gen_case.get('bad'))
                else:
                    tool.m_elem2(sink, flag, gen_case['tag'], gen_case['item3'], log, gen_case.get('bad'))
            flows += 1
            if flows >= 900:
                break
        self.assertGreaterEqual(flows, 900)
        self.assertEqual(len(per_fam), 10)


class _FakeImage(tool.Image):
    def __init__(self):
        self.data = b''
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        return bytes([0x90] * n)

if __name__ == '__main__':
    unittest.main()
