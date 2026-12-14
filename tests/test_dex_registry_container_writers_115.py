import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import dex_registry_container_writers_115 as tool  # noqa: E402
import fde_extents  # noqa: E402

FOLDER = ROOT / 'research/work-items/dex-registry-container-writers-115'


class Fixture:
    data = None
    image = None
    by_start = None


def load_fixture():
    cls = Fixture
    if cls.data is None:
        cls.data = tool.TARGET.read_bytes()
        cls.image = tool.Image(cls.data)
        _, recs, _ = fde_extents.fde_extents(cls.data)
        cls.by_start = dict((r['start'], r) for r in recs)
        tool.derive_copies(cls.image, cls.by_start)
    return cls


def sample(kind, count, step=1):
    out = []
    for n, row in enumerate(tool.gen_cases()):
        if row[1] == kind and n % step == 0:
            out.append(row)
            if len(out) >= count:
                break
    return out


class ContainerWriterTests(unittest.TestCase):
    def setUp(self):
        self.fx = load_fixture()

    def check_rows(self, rows, bad=None):
        cover = set()
        for fam, kind, ci, case in rows:
            got, exp, _ = tool.run_any(self.fx.image, cover, fam, kind, ci, case, bad)
            self.assertIsNone(tool.compare(kind, got, exp), (fam, kind, ci, case))

    def test_every_body_decodes_to_its_unwind_extent(self):
        total = 0
        for cp in tool.COPIES:
            for key in tool.BODY_KEYS:
                ent = cp[key]
                rows = tool.linear(self.fx.image, ent, self.fx.by_start[ent]['end'])
                self.assertGreater(len(rows), 20)
                total += len(rows)
        self.assertEqual(total, 3244)

    def test_stage_roles_follow_call_order(self):
        keys = [(c['key'], c['val'], c['end']) for c in tool.COPIES]
        self.assertEqual(keys[0], (0x2296160, 0x2296fa0, 0x22999e0))
        self.assertEqual(keys[2][0], 0x53206b0)
        for c in tool.COPIES:
            self.assertEqual(tool.calls_in_order(self.fx.image, self.fx.by_start, c['wrap']), [c['seq']])

    def test_map_loop_matches_reconstruction(self):
        self.check_rows(sample('map', 150, 7))

    def test_sequence_loop_matches_reconstruction(self):
        self.check_rows(sample('seq', 120, 7))

    def test_header_and_finish_match_reconstruction(self):
        self.check_rows(sample('header', 120, 3) + sample('finish', 60, 3))

    def test_wrapper_matches_reconstruction(self):
        self.check_rows(sample('wrapper', 120, 5))

    def test_header_marker_table(self):
        vec = tool.Vec(64, b'')
        log = []
        for n, expect in ((0, b'\x90'), (15, b'\x9f'), (16, b'\xdc\x00\x10'), (0xffff, b'\xdc\xff\xff'),
                          (0x10000, b'\xdd\x00\x01\x00\x00')):
            vec = tool.Vec(64, b'')
            tool.m_header(vec, n, log)
            self.assertEqual(bytes(vec.buf), expect)

    def test_reserve_growth_rule(self):
        self.assertEqual(tool.bsl_reserve(0, 0, 1), 8)
        self.assertEqual(tool.bsl_reserve(8, 8, 1), 16)
        self.assertEqual(tool.bsl_reserve(8, 8, 40), 48)

    def test_wrong_reconstructions_are_caught(self):
        subset = tool.control_cases()
        for name in ('hdr_endian', 'flag_skip', 'tree_reverse', 'count_plus1', 'reserve_nodouble'):
            self.assertIsNotNone(tool.run_control(self.fx.image, set(), subset, None, name), name)

    def test_byte_corruptions_are_caught(self):
        subset = tool.control_cases()
        for name, ci, key, mn, pred, from_end, new in tool.BYTE_CONTROLS[:4] + tool.BYTE_CONTROLS[11:14]:
            patch = tool.find_patch(self.fx.image, self.fx.by_start, tool.COPIES[ci], key, mn, pred, from_end, new)
            self.assertIsNotNone(tool.run_control(self.fx.image, set(), subset, patch), name)

    def test_unmodified_bytes_pass_the_control_runner(self):
        self.assertIsNone(tool.run_control(self.fx.image, set(), tool.control_cases()[:120], None, None))

    def test_out_of_range_inputs_are_refused(self):
        with self.assertRaises(tool.Reject):
            tool.check_input(b'not the capture')
        with self.assertRaises(tool.Reject):
            self.fx.image.read(1, 4)
        ent = tool.COPIES[1]['head']
        with self.assertRaises(tool.Reject):
            tool.linear(self.fx.image, ent, self.fx.by_start[ent]['end'] - 2)

    def test_committed_evidence_is_consistent(self):
        summary = json.loads((FOLDER / 'summary.json').read_text())
        measure = json.loads((FOLDER / 'measure.json').read_text())
        self.assertEqual(summary['mismatches'], 0)
        self.assertEqual(summary['cases'], measure['cases'])
        self.assertGreaterEqual(measure['cases'], 10000)
        self.assertGreaterEqual(measure['negative_controls'], 30)
        self.assertEqual(measure['negative_detected'], measure['negative_controls'])
        self.assertEqual(sum(summary['case_families'].values()), summary['cases'])
        rows = (FOLDER / 'functions.tsv').read_text().splitlines()[1:]
        self.assertEqual(len(rows), 33)
        self.assertEqual(sum(int(r.split('\t')[5]) for r in rows), summary['instructions'])

    def test_unexecuted_rows_are_listed_not_hidden(self):
        summary = json.loads((FOLDER / 'summary.json').read_text())
        rows = (FOLDER / 'unexecuted.tsv').read_text().splitlines()[1:]
        self.assertEqual(len(rows), summary['unexecuted_instructions'])


class HardcodedCopiesTests(unittest.TestCase):
    """The hardcoded COPIES table must agree with the committed stage-roles evidence.

    `derive_copies` overwrites key/val/end from the binary at fixture load, so a
    swap in the hardcoded table is invisible whenever the binary is present.
    This test pins the table itself to stage-roles.tsv and needs no binary.
    """

    def test_hardcoded_copies_match_stage_roles(self):
        roles = {}
        for line in (FOLDER / 'stage-roles.tsv').read_text().splitlines()[1:]:
            copy, stage, entry, _derivation = line.split('\t')
            roles[(int(copy), stage)] = int(entry, 16)
        self.assertEqual(len(roles), 12)
        for cp in tool.COPIES:
            for stage in ('key', 'val', 'end', 'elem'):
                self.assertEqual(cp[stage], roles[(cp['copy'], stage)],
                                 (cp['copy'], stage))



class ExactRecordTests(unittest.TestCase):
    """Malformed records are refused before any mutation (no capture fixture needed)."""

    def refused(self, fn):
        with self.assertRaises(tool.Reject):
            fn()

    def test_exact_header_and_vec_refused(self):
        for bad_n in (True, 16.0, -1, 1 << 32):
            vec, log = tool.Vec(64, b''), []
            self.refused(lambda: tool.m_header(vec, bad_n, log))
            self.assertEqual((bytes(vec.buf), log, vec.cap), (b'', [], 64))
        self.refused(lambda: tool.Vec(2, b'abcdef'))
        self.refused(lambda: tool.Vec(True, b''))
        self.refused(lambda: tool.Vec(4, [97]))
        vec, log = tool.Vec(1, b''), []
        self.refused(lambda: tool.m_push(vec, 'abcd', log))
        self.assertEqual((vec.cap, log, bytes(vec.buf)), (1, [], b''))
        self.refused(lambda: tool.bsl_reserve(True, 0, 1))
        self.refused(lambda: tool.bsl_reserve(8, 9, 1))
        self.refused(lambda: tool.bsl_reserve(-1, 0, 1))
        vec, log = tool.Vec(64, b''), []
        self.assertEqual(tool.m_header(vec, 16, log), (2, 0xdc, 16))
        self.assertEqual(bytes(vec.buf), b'\xdc\x00\x10')

    def loop(self, kind='seq', words=(2, 0, 64, 0, 0, 0, 0, 0, 0), items=(10, 11), plan=None, cfg=(0, 0, 0)):
        vec = tool.Vec(64, b'')
        out, log, panic = tool.m_loop(kind, words, vec, cfg, list(items), plan, None)
        return vec, out, log, panic

    def test_exact_loop_records_refused(self):
        cases = [
            dict(kind='bogus'), dict(kind=True),
            dict(words=(2.0, 0, 64, 0, 0, 0, 0, 0, 0)),
            dict(words=(2, 0, 65, 0, 0, 0, 0, 0, 0), items=(10, 11, 12)),
            dict(words=(2, 64, 0, 0, 0, 0, 0, 0, 0), items=(10,)),
            dict(words=(1, 0, 0, 0, 0, 0, 0, 0, -1), items=(10,)),
            dict(words=(1, 0, 0, 0, 0, 0, 0, 0, 2.0), items=(10, 11)),
            dict(words=(2, 0, 64)),
            dict(kind='map', words=(1, 0, 0, 0, 0, 0, 0, 0, 2), plan=('key', True)),
            dict(kind='map', words=(1, 0, 0, 0, 0, 0, 0, 0, 1), items=(10,), plan=('bogus', 0)),
            dict(kind='map', words=(1, 0, 0, 0, 0, 0, 0, 0, 1), items=(10,), cfg=(0, 0, 2.0)),
            dict(items='ab'),
            dict(cfg=(0, 0)),
        ]
        for kw in cases:
            vec = tool.Vec(64, b'')
            args = dict(kind='seq', words=(2, 0, 64, 0, 0, 0, 0, 0, 0), items=[10, 11], plan=None, cfg=(0, 0, 0))
            args.update(kw)
            if type(args['items']) is tuple:
                args['items'] = list(args['items'])
            self.refused(lambda: tool.m_loop(args['kind'], args['words'], vec, args['cfg'], args['items'], args['plan'], None))
            self.assertEqual((bytes(vec.buf), vec.cap), (b'', 64), kw)
        vec, out, log, panic = self.loop()
        self.assertEqual(out, (tool.OK_WORD, None, None))
        self.assertEqual(bytes(vec.buf), b'\x92')
        self.assertEqual([r[0] for r in log], ['elem', 'elem'])
        vec, out, log, panic = self.loop(kind='map', words=(1, 0, 0, 0, 0, 0, 0, 0, 2), plan=('key', 1))
        self.assertEqual(out, tool.err_words('key', 1))
        self.assertEqual(bytes(vec.buf), b'\x92\x92\x92')

    def test_exact_wrapper_and_finish_refused(self):
        for bad_words in ((4, tool.MASK - 10, 1, 2), (4, 0x1000, 9, 2), (4, 0x1000, 1, 99),
                          (4, 0x1000, 1, -1), (2.0, 0x1000, 1, 2), (4, 0x1000, 1.5, 2), (4, 0x1000)):
            self.refused(lambda: tool.m_wrapper(bad_words))
        self.assertEqual(tool.m_wrapper((4, 0x1000, 3, 3)),
                         (2, 0x1000 + 3 * 32, 0x1000 + 4 * 32, 0x1000, 0x1000 + 2 * 32, 0,
                          0x1000 + 4 * 32, 0x1000, 3))
        self.assertEqual(tool.m_wrapper((tool.NICHE, 0x5000, 2, 7)),
                         (1, 0, 0x5000, 2, 1, 0, 0x5000, 2, 7))
        for kw in (dict(cnt=1 << 32), dict(cnt=True), dict(tbuf=[97, 300]), dict(tcap=-1), dict(cnt=2.0)):
            vec, log = tool.Vec(64, b''), []
            args = dict(tcap=8, tbuf=b'ab', cnt=2)
            args.update(kw)
            self.refused(lambda: tool.m_finish_tail(vec, args['tcap'], args['tbuf'], args['cnt'], log))
            self.assertEqual((bytes(vec.buf), log), (b'', []), kw)
        vec, log = tool.Vec(64, b''), []
        tool.m_finish_tail(vec, 8, b'ab', 2, log)
        self.assertEqual(bytes(vec.buf), b'\x92ab')
        self.assertEqual(log, [('memcpy', 2), ('dealloc', 8)])

    def test_exact_entry_and_error_records_refused(self):
        self.refused(lambda: tool.err_words('bogus', 0))
        self.refused(lambda: tool.err_words('key', -1))
        self.refused(lambda: tool.err_words('key', True))
        self.assertEqual(tool.err_words('elem', 3)[0] & 0xff, 3)
        counters = dict(key=0, val=0, end=0, elem=0)
        vec, log = tool.Vec(64, b''), []
        bad_counters = dict(counters, key=True)
        self.refused(lambda: tool.m_entry(vec, (0, 0, 0), 'W', 10, None, bad_counters, log))
        self.assertEqual((bytes(vec.buf), log), (b'', []))
        self.refused(lambda: tool.m_entry(vec, (0, 0, 0), 'W', 1.5, None, dict(counters), log))
        self.refused(lambda: tool.m_elem((0, 0, 0), 'X', 10, None, dict(counters), log))
        self.refused(lambda: tool.state_tuple((0, 0), 'W'))
        self.assertEqual((bytes(vec.buf), log), (b'', []))
        self.assertIsNone(tool.m_entry(vec, (0, 0, 2), 'W', 10, None, dict(counters), log))
        self.assertEqual(bytes(vec.buf), b'')
        self.assertEqual([r[0] for r in log], ['key', 'val', 'end'])

    def test_exact_machine_records_refused(self):
        img = _FakeImage()
        m = tool.Machine(img, set(), {}, {}, set())
        self.refused(lambda: m.store(0x20000000, -1, 8))
        self.refused(lambda: m.store(0x20000000, 1 << 64, 8))
        self.refused(lambda: m.load(0x20000000, True))
        self.refused(lambda: m.poke(0x20000000, [65, 300]))
        self.refused(lambda: m.peek(0x20000000, 2))
        self.refused(lambda: m.cond(16))
        self.refused(lambda: m.alu('add', 1, 2, 3))
        self.refused(lambda: m.alu('bogus', 1, 2, 8))
        m.store(0x20000000, 0x1122334455667788, 8)
        self.assertEqual(m.load(0x20000000, 8), 0x1122334455667788)
        m.regs[4] = tool.SCRATCH_LO
        self.refused(lambda: m.push(1))
        self.assertEqual(m.regs[4], tool.SCRATCH_LO)
        self.refused(lambda: tool.write_writer(m, 8, b'ab', 2.0, 0, 0))
        self.refused(lambda: m.peek(tool.WR, 8))
        self.refused(lambda: tool.Insn(va=0, length=1, raw=b'\x90'))
        self.refused(lambda: tool.decode(img, True))

    def test_exact_compare_verdicts(self):
        got = dict(out=(1, 0, 0), cap=8, data=b'a', log=[('alloc', 8)], panic=None)
        exp = dict(out=(True, 0, 0), cap=8, data=bytearray(b'a'), log=[('alloc', True)], panic=None)
        self.assertIsNotNone(tool.compare('map', got, exp))
        exp2 = dict(out=(1, None, None), cap=8, data=b'a', log=[('alloc', 8)], panic=None)
        self.assertIsNone(tool.compare('map', got, exp2))
        exp3 = dict(out=(1, 0, 0), cap=8, data=b'a', log=[('alloc', 8)], panic='alloc')
        self.assertIsNotNone(tool.compare('map', got, exp3))
        self.assertIsNotNone(tool.compare('bogus', got, exp2))

    def test_exact_case_records_and_flows(self):
        self.refused(lambda: tool.Rng(True))
        self.refused(lambda: tool.Rng(1).below(0))
        img = _FakeImage()
        case = dict(seed=1, iter=('slices', 1, 1), writer=(8, b'', 0, 0, 0))
        self.refused(lambda: tool.run_any(img, set(), 'loop', 'map', True, case))
        bad_case = dict(seed=1, iter=('slices', 1.0, 1), writer=(8, b'', 0, 0, 0))
        self.refused(lambda: tool.run_any(img, set(), 'loop', 'map', 0, bad_case))
        bad_hdr = dict(seed=1, family='header', n=1 << 32, writer=(8, b'', 0, 0, 0))
        self.refused(lambda: tool.run_any(img, set(), 'direct', 'header', 0, bad_hdr))
        flows = 0
        per_kind = {}
        for fam, kind, ci, gen_case in tool.gen_cases():
            if per_kind.get((fam, kind), 0) >= 130:
                continue
            per_kind[(fam, kind)] = per_kind.get((fam, kind), 0) + 1
            if fam == 'loop':
                tool._loop_case_snapshot(gen_case)
                spec = gen_case['iter']
                elem = tool.MAP_ELEM if kind == 'map' else tool.SEQ_ELEM
                if spec[0] == 'slices':
                    words = (2, 0, spec[1] * elem, 0, spec[2] * elem, 0, 0, 0, 0)
                    n = spec[1] + spec[2]
                elif spec[0] == 'tree':
                    n = 3
                    words = (1, 0, 0, 0, 1, 0, 0, 0, n)
                else:
                    n = 0
                    words = (0,) * 9
                cap, data, flag, w18, w1a = gen_case['writer']
                vec = tool.Vec(cap, data)
                out, log, panic = tool.m_loop(kind, words, vec, (w18, w1a, flag), list(range(n)),
                                              gen_case.get('plan'), gen_case.get('alloc_fail'))
                self.assertTrue(out is None or (type(out) is tuple and len(out) == 3))
                flows += 1
            else:
                tool._direct_case_snapshot(gen_case)
                if kind == 'wrapper':
                    cwords = gen_case['container']['words']
                    if cwords[0] != tool.NICHE:
                        it = tool.m_wrapper(cwords)
                        self.assertEqual(len(it), 9)
                flows += 1
            if flows >= 650:
                break
        self.assertGreaterEqual(flows, 650)
        self.assertEqual(len(per_kind), 5)


class _FakeImage(tool.Image):
    def __init__(self):
        self.data = b''
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        return bytes([0x90] * n)

if __name__ == '__main__':
    unittest.main()
