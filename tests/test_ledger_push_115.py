import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import ledger_push_115 as t  # noqa: E402

WORK = ROOT / 'research' / 'work-items' / 'fees-ledger-push-115'
_CACHE = {}


def loaded():
    if not _CACHE:
        data = (ROOT / t.BINARY).read_bytes()
        t.check_digest(data)
        img = t.Image(data)
        fdes = t.Fdes(img)
        code, extents = t.decode_subjects(img, fdes)
        _CACHE.update(data=data, img=img, fdes=fdes, code=code, extents=extents)
    return _CACHE


def first_cases(per_group):
    seen, out = {}, []
    for group, fn, c in t.case_stream():
        seen[group] = seen.get(group, 0) + 1
        if seen[group] <= per_group:
            out.append((group, fn, c))
    return out


def hand_case(shape, hash_, items_hashes, cap, growth=None, key=bytes(range(1, 21)), fail=()):
    table = t.RawTable(8)
    rows = []
    for k, h in enumerate(items_hashes):
        table.insert(h, k)
        rows.append(t.make_row(shape, bytes([k]) * shape['vsize'], h, bytes([0x40 + k]) * 20))
    return dict(table=table, growth=7 - len(items_hashes) if growth is None else growth, items=len(items_hashes),
                rows=rows, cap=cap, fail=fail, hash=hash_, key=key, value=bytes([0xa5]) * shape['vsize'],
                kind='vacant', nrows=len(items_hashes))


class Setup(unittest.TestCase):
    def setUp(self):
        self.s = loaded()


class DecoderTests(Setup):
    def test_digest_and_extents(self):
        self.assertEqual(hashlib.sha256(self.s['data']).hexdigest(), t.SHA256)
        for fn in t.SUBJECTS:
            lo, hi = self.s['extents'][fn]
            self.assertEqual(lo, fn)
            self.assertGreater(hi - lo, 150)

    def test_instruction_counts(self):
        counts = {fn: sum(1 for v in self.s['code'] if self.s['extents'][fn][0] <= v < self.s['extents'][fn][1])
                  for fn in t.SUBJECTS}
        self.assertEqual(counts, {t.S_PA: 253, t.S_PB: 265, t.S_EA: 40, t.S_EB: 37})

    def test_reserve_rehash_bodies_decode_to_their_fde_ends(self):
        expected = {t.R_A: (0x3ed9141, 454), t.R_B: (0x3ee2461, 455)}
        for fn, (end, count) in expected.items():
            self.assertEqual(self.s['extents'][fn], (fn, end))
            self.assertEqual(sum(fn <= v < end for v in self.s['code']), count)

    def test_ud2_is_decoded_but_never_run(self):
        ins = t.decode_one(b'\x0f\x0b' + b'\x90' * 16, 0, 0x1000)
        self.assertEqual((ins.op, ins.size), ('ud2', 2))

    def test_unlisted_opcode_refused(self):
        with self.assertRaises(t.EvidenceError):
            t.decode_one(b'\x0f\x0a' + b'\x90' * 16, 0, 0x1000)

    def test_not_an_fde_start(self):
        with self.assertRaises(t.EvidenceError):
            t.decode_subjects_one(self.s['img'], self.s['fdes'], t.S_PA + 1)

    def test_bad_digest(self):
        with self.assertRaises(t.EvidenceError):
            t.check_digest(self.s['data'][:-1] + bytes([self.s['data'][-1] ^ 1]))


class ModelTests(unittest.TestCase):
    """Hand-computed answers, independent of the interpreter."""

    def test_bucket_arithmetic(self):
        self.assertEqual([t.full_cap(n) for n in (4, 8, 16, 32, 64)], [3, 7, 14, 28, 56])
        self.assertEqual([t.buckets_for(c) for c in (1, 3, 4, 7, 8, 14, 15, 29)], [4, 4, 8, 8, 16, 16, 32, 64])

    def test_push_into_empty_table(self):
        shape = t.SHAPE[t.S_PA]
        c = hand_case(shape, 0x2a << 57 | 5, [], 0)
        res = t.model_push(shape, c, [(0, shape['vsize'])])
        cap, rows, table, slot, h = res[1]
        self.assertEqual((res[0], cap, slot, len(rows)), ('ok', 1, 5, 1))
        self.assertEqual(table[1][5], 0x2a)
        self.assertEqual((table[3], table[4]), (6, 1))
        self.assertEqual(table[2][5], 0)

    def test_vector_growth_sequence(self):
        shape = t.SHAPE[t.S_PB]
        caps = []
        for n in range(0, 8):
            c = hand_case(shape, 1 << 57 | n, [1 << 57 | k for k in range(n)], n)
            caps.append(t.model_push(shape, c, [(0, shape['vsize'])])[1][0])
        self.assertEqual(caps, [1, 2, 4, 6, 8, 10, 12, 14])

    def test_full_budget_resizes_table(self):
        shape = t.SHAPE[t.S_PA]
        c = hand_case(shape, 3, [i for i in range(7)], 7, growth=0)
        res = t.model_push(shape, c, [(0, shape['vsize'])])
        self.assertEqual(res[1][2][0], 16)
        self.assertEqual(res[1][2][3], 14 - 8)

    def test_items_overflow_panics(self):
        shape = t.SHAPE[t.S_PA]
        c = hand_case(shape, 3, [], 0)
        c['items'] = t.U64
        self.assertEqual(t.model_push(shape, c, [(0, 0xe0)]), ('panic', t.LOC_ITEMS_OVERFLOW))

    def test_alloc_failure_paths(self):
        shape = t.SHAPE[t.S_PB]
        one = hand_case(shape, 3, [1, 2, 3], 3, fail=(1,))
        self.assertEqual(t.model_push(shape, one, [(0, 0x50)])[1][0], 4)
        both = hand_case(shape, 3, [1, 2, 3], 3, fail=(1, 2))
        self.assertEqual(t.model_push(shape, both, [(0, 0x50)]), ('panic', ('alloc', 4 * 0x70, 8)))
        exact = hand_case(shape, 3, [1], 1, fail=(1,))
        self.assertEqual(t.model_push(shape, exact, [(0, 0x50)]), ('panic', ('alloc', 2 * 0x70, 8)))

    def test_default_values(self):
        a, b = t.default_value(t.S_EA), t.default_value(t.S_EB)
        self.assertEqual((len(a), len(b)), (0xe0, 0x50))
        self.assertEqual(int.from_bytes(a[0x88:0x90], 'little'), 8)
        self.assertEqual(int.from_bytes(a[0xa8:0xb0], 'little'), 8)
        self.assertEqual(int.from_bytes(b[0x08:0x10], 'little'), 8)
        self.assertEqual(int.from_bytes(b[0x28:0x30], 'little'), 8)
        self.assertEqual(sum(a) + sum(b), 32)

    def test_occupied_bounds(self):
        c = dict(kind='occupied', index=4, nrows=4)
        self.assertEqual(t.model_entry(t.S_EA, c), ('panic', t.LOC_BOUNDS_ENTRY))
        self.assertEqual(t.model_entry(t.S_EB, dict(c, index=3)), ('ok', 3))


class InterpreterTests(Setup):
    def check(self, cases):
        for group, fn, c in cases:
            obs, _ = t.observe(self.s['img'], self.s['code'], fn, c)
            self.assertTrue(t.agree(fn, obs, t.expected(fn, c)), (group, obs[:2]))

    def test_first_vectors_match_model(self):
        self.check(first_cases(120))

    def test_hand_case_runs_on_bytes(self):
        for fn in (t.S_PA, t.S_PB):
            shape = t.SHAPE[fn]
            c = hand_case(shape, 0x2a << 57 | 5, [0x11 << 57 | 1, 0x12 << 57 | 2], 2)
            obs, _ = t.run_push(self.s['img'], self.s['code'], fn, c)
            self.assertEqual(obs[0], 'ok')
            self.assertEqual(obs[2][0], 4)
            self.assertEqual(obs[2][3], 5)

    def test_full_table_executes_each_reserve_rehash_body(self):
        for fn, target, end in ((t.S_PA, t.R_A, 0x3ed9141), (t.S_PB, t.R_B, 0x3ee2461)):
            shape = t.SHAPE[fn]
            hashes = [(k << 57) | k for k in range(7)]
            c = hand_case(shape, (7 << 57) | 7, hashes, 8, growth=0)
            obs, machine = t.run_push(self.s['img'], self.s['code'], fn, c)
            self.assertTrue(t.agree(fn, obs, t.expected(fn, c)))
            self.assertEqual(machine.rehash, 1)
            self.assertTrue(any(target <= va < end for va in machine.seen))

    def test_rehash_stub_is_reached(self):
        n = 0
        for _, fn, c in first_cases(400):
            if fn in t.SHAPE and c['growth'] == 0 and c['items'] != t.U64 and not c['fail']:
                _, m = t.observe(self.s['img'], self.s['code'], fn, c)
                n += m.rehash
        self.assertGreater(n, 5)

    def test_entry_vacant_arm_pushes_default_value(self):
        shape = t.SHAPE[t.S_PA]
        c = hand_case(shape, 0x33 << 57 | 6, [0x11 << 57 | 1], 4)
        obs, _ = t.run_entry(self.s['img'], self.s['code'], t.S_EA, c)
        self.assertEqual((obs[0], obs[2][3]), ('ok', 1))
        row = obs[2][1][1]
        self.assertEqual(int.from_bytes(row[0x88:0x90], 'little'), 8)


class NegativeTests(Setup):
    def test_every_wrong_model_is_caught(self):
        ctl = t.control_vectors()
        for name, fn, variant in t.wrong_models():
            caught = False
            for g, payload in ctl:
                if g != fn:
                    continue
                obs, _ = t.observe(self.s['img'], self.s['code'], g, payload)
                if not t.agree(g, obs, t.expected(g, payload, variant)):
                    caught = True
                    break
            self.assertTrue(caught, name)

    def test_byte_mutants_are_caught(self):
        ctl = [x for x in t.control_vectors()][::5]
        muts = t.mutant_list(self.s['code'], self.s['extents'])
        self.assertGreater(len(muts), 80)
        caught = 0
        for name, patch, va in muts[::6]:
            img = t.Image(self.s['data'], patch)
            fn = next(f for f, (lo, hi) in self.s['extents'].items() if lo <= next(iter(patch)) < hi)
            lo, hi = self.s['extents'][fn]
            try:
                fresh = t.decode_range(img, lo, hi)
            except t.EvidenceError:
                caught += 1
                continue
            c2 = {v: i for v, i in self.s['code'].items() if not lo <= v < hi}
            c2.update({i.va: i for i in fresh})
            if t.detects(img, c2, ctl, {fn} | {e for e, p in t.PUSH_OF.items() if p == fn}):
                caught += 1
        self.assertGreaterEqual(caught, len(muts[::6]) - 3)

    def test_patched_image_fails_selfcheck(self):
        for va, val in ((0x3ec8cbd, 0x38), (0x3ec8cdd, 2), (0x3ec7c6f, 0x60)):
            with self.assertRaises((t.EvidenceError, t.Unmodelled)):
                t.selfcheck(t.Image(self.s['data'], {va: val}), self.s['fdes'])

    def test_stale_rows_list_is_refused(self):
        with self.assertRaises(IndexError):
            t.stale_case()

    def test_bad_allocation_arguments_are_refused(self):
        shape = t.SHAPE[t.S_PA]
        m = t.new_machine(self.s['img'], self.s['code'], shape)
        m.regs[t.R['r8']], m.regs[t.R['r9']] = 4, 0x100
        with self.assertRaises(t.Unmodelled):
            m.stubs[t.FINISH_GROW]()


class EvidenceFiles(unittest.TestCase):
    def test_measure_and_manifest(self):
        if not WORK.exists():
            self.fail('work item folder missing')
        m = json.loads((WORK / 'measure.json').read_text())
        self.assertEqual(m['cases'], 10600)
        self.assertEqual(m['negative_controls'], m['negative_detected'])
        self.assertGreaterEqual(m['negative_controls'], 30)
        for line in (WORK / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split('  ')
            self.assertEqual(hashlib.sha256((WORK / name).read_bytes()).hexdigest(), digest, name)

    def test_evidence_matches_subjects(self):
        e = json.loads((WORK / 'evidence.json').read_text())
        self.assertEqual(e['sha256'], t.SHA256)
        self.assertEqual(e['vectors'], 10600)
        self.assertEqual(e['subjects']['push_a'], [hex(t.S_PA), '0x3ec8f88'])
        self.assertEqual(e['subjects']['reserve_rehash_a'], [hex(t.R_A), '0x3ed9141'])
        self.assertEqual(e['subjects']['reserve_rehash_b'], [hex(t.R_B), '0x3ee2461'])
        self.assertEqual(e['reserve_rehash_body_calls'], 1712)
        self.assertEqual(e['mutants']['detected'] + e['mutants']['survivors'], e['mutants']['listed'])
        controls = (WORK / 'controls.tsv').read_text()
        self.assertIn('reserve_rehash_a:0x3ed8f36:tag shift +1\tdetected', controls)
        self.assertIn('reserve_rehash_b:0x3ee2256:tag shift +1\tdetected', controls)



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
        class Real(float):
            pass
        class Buf(bytearray):
            pass
        self.assertEqual(t.check_digest(b'', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')
        self.assertEqual(t.uleb(b'\x80\x01', 0), (128, 2))
        self.assertEqual(t.signed(0xff, 8), -1)
        self.assertEqual(t.signed(0x7f, 8), 0x7f)
        self.assertEqual(t.b2f(t.f2b(1.5)), 1.5)
        self.assertEqual(t.full_cap(8), 7)
        self.assertEqual(t.full_cap(16), 14)
        self.assertEqual(t.buckets_for(3), 4)
        self.assertEqual(t.buckets_for(7), 8)
        self.assertEqual(t.buckets_for(8), 16)
        for fn, args in ((t.check_digest, (Blob(b''),)),
                         (t.check_digest, (b'', Text('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'))),
                         (t.sections, (Blob(b''),)),
                         (t.sections, (bytearray(b''),)),
                         (t.uleb, (Blob(b'\x80\x01'), 0)),
                         (t.uleb, (b'\x80\x01', Va(0))),
                         (t.signed, (Va(0xff), 8)),
                         (t.signed, (0xff, True)),
                         (t.f2b, (Real(1.5),)),
                         (t.f2b, (1,)),
                         (t.b2f, (Va(0),)),
                         (t.full_cap, (Va(8),)),
                         (t.full_cap, (True,)),
                         (t.buckets_for, (Va(8),))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)

class DeletedFieldControls(unittest.TestCase):
    def test_deleted_fields_refuse_before_mutating(self):
        # del table.vals crashed insert() with AttributeError
        # only after the control byte had already been set;
        # del table.mask crashed set_ctrl after ctrl moved.
        rng = t.Rng(7)
        del rng.s
        with self.assertRaises(ValueError):
            rng.next()
        tb = t.RawTable(8)
        del tb.vals
        with self.assertRaises(ValueError):
            tb.insert(0x55 << 57 | 3, 9)
        self.assertEqual(tb.ctrl[3], 0xff)
        tb = t.RawTable(8)
        del tb.mask
        with self.assertRaises(ValueError):
            tb.set_ctrl(3, 0x55)
        self.assertEqual(tb.ctrl[3], 0xff)
        tb = t.RawTable(8)
        del tb.ctrl
        with self.assertRaises(ValueError):
            tb.copy()
        tb = t.RawTable(8)
        self.assertEqual(tb.insert(0x55 << 57 | 3, 9), 3)
        self.assertEqual(tb.vals[3], 9)

    def test_respelled_fields_refuse_before_mutating(self):
        # A str-subclass key hash-equal to a field name is not
        # that field: respelled fields refuse like deleted ones,
        # before any state moves; exact objects are unchanged.
        class _Resp(str):
            pass

        def _respell(obj, field):
            obj.__dict__[_Resp(field)] = obj.__dict__.pop(field)

        rng = t.Rng(7)
        _respell(rng, "s")
        with self.assertRaises(ValueError):
            rng.next()
        tb = t.RawTable(8)
        _respell(tb, "vals")
        with self.assertRaises(ValueError):
            tb.insert(0x55 << 57 | 3, 9)
        self.assertEqual(tb.ctrl[3], 0xff)
        tb = t.RawTable(8)
        _respell(tb, "mask")
        with self.assertRaises(ValueError):
            tb.set_ctrl(3, 0x55)
        self.assertEqual(tb.ctrl[3], 0xff)
        tb = t.RawTable(8)
        self.assertEqual(tb.insert(0x55 << 57 | 3, 9), 3)
        self.assertEqual(tb.vals[3], 9)



class StateDomainRefusalTests(unittest.TestCase):
    def test_rng_state_and_bounds_refused(self):
        r = t.Rng(7)
        for bad in (0, -1, t.U64 + 1, 1.5, True):
            r.s = bad
            with self.assertRaises(ValueError):
                r.next()
        r = t.Rng(7)
        for call in (lambda: r.below(0), lambda: r.below(-3),
                     lambda: r.below(2.0), lambda: r.bytes(-1),
                     lambda: r.pick(()), lambda: r.pick(5)):
            with self.assertRaises(ValueError):
                call()

    def test_table_construction_and_state_refused(self):
        for bad in (0, 1, 2, 3, 5, 6, 7, -4, 4.0, True, '8'):
            with self.assertRaises(ValueError):
                t.RawTable(bad)
        table = t.RawTable(8)
        table.mask = 0
        with self.assertRaises(ValueError):
            table.find_slot(9)
        table = t.RawTable(8)
        table.ctrl[16] = 0x00
        with self.assertRaises(ValueError):
            table.find_slot(9)
        table = t.RawTable(8)
        table.vals[0] = -1
        with self.assertRaises(ValueError):
            table.copy()

    def test_set_ctrl_find_slot_insert_refused(self):
        table = t.RawTable(8)
        for i, v in ((-1, 1), (8, 1), (100, 1), (0, True), (0, 1.0)):
            with self.assertRaises(ValueError):
                table.set_ctrl(i, v)
        for h in (-1, t.U64 + 1, 1.0):
            with self.assertRaises(ValueError):
                table.find_slot(h)
        for val in (-1, t.U64 + 1, 1.0, True):
            with self.assertRaises(ValueError):
                table.insert(5, val)
        full = t.RawTable(4)
        for i in range(4):
            full.insert(i * 0x1111111111111111, i)
        with self.assertRaises(ValueError):
            full.find_slot(123)

    def test_capacity_and_row_helpers_refused(self):
        for n in (-5, 0, 3, 5, 6, 7, 9):
            with self.assertRaises(ValueError):
                t.full_cap(n)
        for cap in (-1, t.U64 + 1):
            with self.assertRaises(ValueError):
                t.buckets_for(cap)
        shape = {'hoff': 8, 'koff': 16}
        raw = bytes(range(36))
        for ranges in ([(-4, 4)], [(8, 4)], [(0, 100)], [(0.0, 4)]):
            with self.assertRaises(ValueError):
                t.row_view(shape, raw, ranges)
        with self.assertRaises(ValueError):
            t.make_row(shape, b'v', -1, b'k')
        with self.assertRaises(ValueError):
            t.make_row(shape, b'v', 1.0, b'k')

    def test_in_domain_still_accepted(self):
        self.assertEqual(t.full_cap(8), 7)
        self.assertEqual(t.buckets_for(8), 16)
        table = t.RawTable(8)
        slot = table.insert(0x1234, 0)
        self.assertEqual(table.vals[slot], 0)
        r = t.Rng(7)
        self.assertTrue(0 <= r.below(10) < 10)
        self.assertEqual(len(r.bytes(20)), 20)


def _pinned_constants_refused_1245():
    # U64 rebound widened accepted capacities, SHAPE/DEFAULT_PARTS
    # rebound changed row geometry, subject addresses rebound attested
    # other push/entry bodies, panic locations rebound moved
    # overflow/bounds sites, EMPTY/DELETED rebound changed control
    # bytes, SHA256 rebound moved the identity; any name deleted crashed
    # raw or passed unchecked.
    import ledger_push_115 as mod
    names = ('BINARY', 'SHA256', 'I64_MIN', 'I64_MAX', 'U64',
             'PANIC_SLOTS', 'R', 'NAMES64', 'CC', 'ALU', 'S_PA', 'S_PB',
             'S_EA', 'S_EB', 'SUBJECTS', 'R_A', 'R_B', 'CALLEES', 'NAMES',
             'PUSH_OF', 'SLOT_MEMCPY', 'SLOT_ALLOC_ERR', 'FINISH_GROW',
             'LOC_ITEMS_OVERFLOW', 'LOC_BOUNDS_ENTRY', 'LOC_OTHER',
             'SHAPE', 'DEFAULT_PARTS', 'EMPTY', 'DELETED', 'PAD', 'GROUPS')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.buckets_for(0)
        except ValueError as exc:
            assert 'not the pinned value' in str(exc), exc
        else:
            raise AssertionError('tampered constant accepted')
    try:
        for field in names:
            setattr(mod, field, object())
            try:
                refused()
            finally:
                setattr(mod, field, saved[field])
        mod.SUBJECTS = ()
        try:
            refused()
        finally:
            mod.SUBJECTS = saved['SUBJECTS']
        del mod.U64
        try:
            refused()
        finally:
            mod.U64 = saved['U64']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.full_cap(8) == 7
    assert mod.full_cap(16) == 14
    assert mod.buckets_for(0) == 4
    assert mod.buckets_for(7) == 8
    assert mod.buckets_for(8) == 16
    assert mod.EMPTY == 0xff and mod.DELETED == 0x80
    assert mod.SUBJECTS[0] == mod.S_PA
    assert mod.NAMES[mod.S_EA] == 'entry_a'


class PinnedConstantsRefused1245(unittest.TestCase):
    def test_pinned_constants_refused_1245(self):
        _pinned_constants_refused_1245()

if __name__ == '__main__':
    unittest.main()
