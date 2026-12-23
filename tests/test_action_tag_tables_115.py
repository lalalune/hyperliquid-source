import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import action_tag_tables_115 as t  # noqa: E402

IMAGE = None


def image():
    global IMAGE
    if IMAGE is None:
        IMAGE = t.Image()
    return IMAGE


class TableTests(unittest.TestCase):
    def test_tables_are_inside_functions(self):
        img = image()
        for spec in (t.SELECTOR, t.CLASSIFIER):
            rows = img.table(spec)
            self.assertEqual(len(rows), 92)
            self.assertTrue(all(spec[0] <= a < spec[1] for a in rows))

    def test_distinct_targets(self):
        img = image()
        self.assertEqual(len(set(img.table(t.SELECTOR))), 36)
        self.assertEqual(len(set(img.table(t.CLASSIFIER))), 7)

    def test_arm_tables_match_jump_tables(self):
        img = image()
        sel = img.table(t.SELECTOR)
        empty = {i for i, a in enumerate(sel) if a == 0x2bdb5f5}
        self.assertEqual(empty, set(range(92)) - set(t.SELECTOR_ARMS))
        cls = img.table(t.CLASSIFIER)
        false_arms = {i for i, a in enumerate(cls) if a == 0x36c3115}
        self.assertEqual(false_arms, set(range(92)) - set(t.CLASSIFIER_ARMS))

    def test_tag_index(self):
        self.assertEqual(t.tag_index(0x86), 0)
        self.assertEqual(t.tag_index(0x85), 0x14)
        self.assertEqual(t.tag_index(0), 0x14)
        self.assertEqual(t.tag_index(0xe1), 91)


class BehaviourTests(unittest.TestCase):
    def test_selector_matches_bytes(self):
        self.assertEqual(t.compare(image(), t.SELECTOR, 1500, 99), (1500, 0))

    def test_classifier_matches_bytes(self):
        self.assertEqual(t.compare(image(), t.CLASSIFIER, 1500, 99), (1500, 0))

    def test_every_arm_is_exercised(self):
        img = image()
        seen = set()
        for c in range(97 * 7):
            tags = t.case_tags(t.Rng(5 + 977 * c), c)
            seen.add(tags[0])
        self.assertTrue(set(range(0x86, 0x86 + 92)) <= seen)

    def test_empty_result_word(self):
        img = image()
        mem, addrs, obs = t.run_bytes(img, t.SELECTOR, [0x86], 3, 9)
        self.assertEqual(obs[0], ())
        self.assertEqual(obs[1][:2], (0x1a2).to_bytes(2, 'little'))
        self.assertEqual(obs[1][8:16], bytes(8))

    def test_default_index_for_low_tags(self):
        img = image()
        for tag in (0, 0x85):
            _, _, obs = t.run_bytes(img, t.CLASSIFIER, [tag], 3, 9)
            self.assertEqual(obs, (0, ()))


class NegativeTests(unittest.TestCase):
    def test_wrong_arm_detected(self):
        arms = t.with_arm(t.SELECTOR_ARMS, 2, (t.SEL_FWD, 0x2cf0450))
        _, bad = t.compare(image(), t.SELECTOR, 300, 1, arms)
        self.assertGreater(bad, 0)

    def test_byte_corruption_detected(self):
        img = image()
        img.patches[0x36c313e] = 0
        try:
            _, bad = t.compare(img, t.CLASSIFIER, 300, 1)
        finally:
            del img.patches[0x36c313e]
        self.assertGreater(bad, 0)

    def test_out_of_table_tag_refused(self):
        img = image()
        mem, addrs = t.fresh(img, t.Rng(1), [0xe2])
        with self.assertRaises(ValueError):
            t.model_selector(mem, addrs[0], 0)
        with self.assertRaises(ValueError):
            t.model_classifier(mem, addrs[0])

    def test_wrong_digest_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            bogus = Path(tmp) / 'x'
            bogus.write_bytes(b'not a node')
            with self.assertRaises(ValueError):
                t.Image(bogus)

    def test_unsupported_opcode_faults(self):
        img = image()
        img.patches[0x36c30f0] = 0xF4
        try:
            with self.assertRaises(t.Fault):
                t.run_bytes(img, t.CLASSIFIER, [0x86], 1, 1)
        finally:
            del img.patches[0x36c30f0]

    def test_all_controls_detected(self):
        rows = t.run_controls(image())
        self.assertGreaterEqual(len(rows), 30)
        self.assertTrue(all(r[2] for r in rows))


class EvidenceTests(unittest.TestCase):
    def test_regeneration_is_deterministic(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            t.generate(Path(a) / 'x', cases_per_function=200)
            t.generate(Path(b) / 'x', cases_per_function=200)
            for p in sorted((Path(a) / 'x').iterdir()):
                self.assertEqual(p.read_bytes(), (Path(b) / 'x' / p.name).read_bytes())
            measure = json.loads((Path(a) / 'x' / 'measure.json').read_text())
            self.assertEqual(measure['mismatches'], 0)
            self.assertEqual(measure['negative_controls'], measure['negative_detected'])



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
        self.assertEqual(t.tag_index(0x86), 0)
        self.assertEqual(t.tag_index(0), 0x14)
        self.assertEqual(t.stack_view({0: 5})[0], 5)
        self.assertEqual(len(t.stack_view({})), 6)
        self.assertEqual(t.with_arm({1: 'a'}, 2, 'b'), {1: 'a', 2: 'b'})
        self.assertEqual(t.with_arm({1: 'a'}, 1, None), {})
        self.assertEqual(len(t.digest(('ok', 1))), 16)
        for fn, args in ((t.tag_index, (True,)),
                         (t.tag_index, (Va(0x86),)),
                         (t.stack_view, (Map({0: 5}),)),
                         (t.stack_view, ([(0, 5)],)),
                         (t.with_arm, (Map({1: 'a'}), 2, 'b')),
                         (t.with_arm, ({1: 'a'}, True, 'b')),
                         (t.with_arm, ({1: 'a'}, Va(2), 'b')),
                         (t.digest, (['ok', 1],)),
                         (t.digest, (Got(('ok', 1)),))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)

class DeletedFieldControls(unittest.TestCase):
    def test_deleted_fields_refuse_before_mutating(self):
        # del rng.s / mem.regions / knobs.base crashed next()/
        # add()/model_classifier() with AttributeError instead of
        # the ValueError other malformed state gets.
        rng = t.Rng(7)
        del rng.s
        with self.assertRaises(ValueError):
            rng.next()
        mem = t.Mem(None)
        del mem.regions
        with self.assertRaises(ValueError):
            mem.add(t.OBJ_BASE, 0x80)
        mem = t.Mem(None)
        mem.add(t.OBJ_BASE, 0x80)
        mem.w(t.OBJ_BASE, 8, 0)
        knobs = t.Knobs()
        del knobs.base
        with self.assertRaises(ValueError):
            t.model_classifier(mem, t.OBJ_BASE, k=knobs)
        self.assertEqual(t.Rng(7).next(), t.Rng(7).next())
        self.assertEqual(t.model_classifier(mem, t.OBJ_BASE), (0, ()))
        self.assertEqual(mem.u(t.OBJ_BASE, 8), 0)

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
        mem = t.Mem(None)
        _respell(mem, "regions")
        with self.assertRaises(ValueError):
            mem.add(t.OBJ_BASE, 0x80)
        mem = t.Mem(None)
        mem.add(t.OBJ_BASE, 0x80)
        mem.w(t.OBJ_BASE, 8, 0)
        knobs = t.Knobs()
        _respell(knobs, "base")
        with self.assertRaises(ValueError):
            t.model_classifier(mem, t.OBJ_BASE, k=knobs)
        self.assertEqual(t.Rng(7).next(), t.Rng(7).next())
        self.assertEqual(t.model_classifier(mem, t.OBJ_BASE), (0, ()))
        self.assertEqual(mem.u(t.OBJ_BASE, 8), 0)


class TagIndexDomainControls(unittest.TestCase):
    def test_out_of_domain_tags_refuse(self):
        # A negative tag used to fall into the low/default arm and a
        # tag at or past 0x86 + 92 returned an index outside the
        # 92-entry table, even though both models refuse such tags.
        for tag in (-1, -0x86, 0xe2, 0xff, 1 << 64):
            with self.assertRaisesRegex(ValueError, 'outside'):
                t.tag_index(tag)
        self.assertEqual(t.tag_index(0), 0x14)
        self.assertEqual(t.tag_index(0x85), 0x14)
        self.assertEqual(t.tag_index(0x86), 0)
        self.assertEqual(t.tag_index(0xe1), 91)



class PinnedConstants2345Test(unittest.TestCase):
    def test_tampered_pinned_constants_refused_2345(self):
        # DIGEST rebound spelled the image check against
        # another binary; TAG_BASE=0x87 sent tag 0x86 to the
        # default arm; TAG_COUNT=1 refused tag 0x87;
        # DEFAULT_INDEX=0 sent low tags to arm 0;
        # EMPTY_WORD/VEC_STRIDE/NEST_FIELD=0 spelled the
        # reconstruction knobs zero.
        saved = {name: getattr(t, name) for name in (
            'DIGEST', 'TAG_BASE', 'TAG_COUNT', 'DEFAULT_INDEX',
            'EMPTY_WORD', 'VEC_STRIDE', 'NEST_FIELD')}
        try:
            for field, bad, call in (
                    ('DIGEST', '0' * 64, lambda: t.Image()),
                    ('TAG_BASE', 0x87, lambda: t.tag_index(0x86)),
                    ('TAG_COUNT', 1, lambda: t.tag_index(0x87)),
                    ('DEFAULT_INDEX', 0, lambda: t.tag_index(0)),
                    ('EMPTY_WORD', 0, t.Knobs),
                    ('VEC_STRIDE', 0, t.Knobs),
                    ('NEST_FIELD', 0, t.Knobs)):
                setattr(t, field, bad)
                try:
                    with self.assertRaisesRegex(
                            ValueError, 'not the pinned value'):
                        call()
                finally:
                    setattr(t, field, saved[field])
        finally:
            for name, value in saved.items():
                setattr(t, name, value)
        self.assertEqual(t.tag_index(0x86), 0)
        self.assertEqual(t.tag_index(0), 0x14)
        self.assertEqual(t.tag_index(0xe1), 91)
        knobs = t.Knobs()
        self.assertEqual((knobs.base, knobs.default, knobs.empty,
                          knobs.stride, knobs.nest, knobs.count),
                         (0x86, 0x14, 0x1a2, 0x38, 0x20, 92))

if __name__ == '__main__':
    unittest.main()
