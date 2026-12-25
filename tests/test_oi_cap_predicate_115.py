"""Tests for tools/oi_cap_predicate_115.py: the open-interest at-cap test of node #115 run on its real bytes."""

import itertools
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_cap_predicate_115 as tool  # noqa: E402


def base_world(kind="pred", **fields):
    """A dex with three assets, no caps, no sizes, all prices 7."""
    world = {
        "kind": kind, "stream": 99, "dex": 1, "count": 3, "row_len": 3, "prices": tool.PriceTable((index, 7) for index in range(3)),
        "mode_set": False, "set": [], "set_height": 0, "sizes": {}, "sizes_kind": "tree", "sizes_option": 0,
        "caps": {}, "caps_kind": "tree", "caps_option": 0, "total": 1000, "asset": 10001, "filler": 10001,
    }
    world.update(fields)
    return world


class OiCapPredicateTests(unittest.TestCase):
    def setUp(self):
        self.image = tool.load_image()
        self.harness = tool.Harness(self.image)

    def check(self, world):
        outcome = tool.run_case(self.harness, world)
        self.assertEqual(outcome, tool.spec_for(world))
        return outcome

    def test_digest_mismatch_is_refused(self):
        with self.assertRaises(tool.EvidenceError):
            tool.verify_digest(b"not the node binary")

    def test_threshold_is_floor_of_ninety_percent(self):
        self.assertEqual(tool.threshold(100), 90)
        self.assertEqual(tool.threshold(11), 9)
        self.assertEqual(tool.threshold(0), 0)
        self.assertLess(tool.threshold(tool.MAX_I64), tool.MAX_I64)

    def test_cap_line_in_both_map_shapes(self):
        for shape in ("tree", "flat"):
            for product, want in ((90, 0), (91, 1)):
                world = base_world(count=0, caps={10001: 100}, caps_kind=shape, sizes={10001: 1}, sizes_kind=shape, prices=tool.PriceTable({0: 7, 1: product, 2: 7}))
                self.assertEqual(self.check(world), ("ret", want))

    def test_absent_size_counts_as_zero(self):
        world = base_world(count=0, caps={10001: 100}, prices=tool.PriceTable({0: 7, 1: 10 ** 12, 2: 7}))
        self.assertEqual(self.check(world), ("ret", 0))

    def test_negative_price_and_product_overflow_are_at_cap(self):
        prices = tool.PriceTable({0: 7, 1: 1 << 63, 2: 7})
        self.assertEqual(self.check(base_world(count=0, caps={10001: 100}, prices=prices)), ("ret", 1))
        prices = tool.PriceTable({0: 7, 1: 1 << 62, 2: 7})
        self.assertEqual(self.check(base_world(count=0, caps={10001: 100}, sizes={10001: 4}, prices=prices)), ("ret", 1))

    def test_negative_cap_panics(self):
        outcome = self.check(base_world(count=0, caps={10001: 1 << 63}))
        self.assertEqual(outcome, ("panic", ("unwrap", tool.LOC_PRED_UNWRAP, tool.UNWRAP_LEN)))

    def test_row_bound_panic(self):
        outcome = self.check(base_world(count=0, row_len=1, caps={10001: 5}))
        self.assertEqual(outcome, ("panic", ("bounds", 1, 1, tool.LOC_PRED_BOUNDS)))

    def test_total_line_uses_the_sum_fold(self):
        sizes = {10000: 3, 10002: 4}
        for total, want in ((54, 1), (55, 0), (56, 0)):
            world = base_world(sizes=sizes, total=total)
            self.assertEqual(self.check(world), ("ret", want))

    def test_set_mode_reads_only_the_set(self):
        world = base_world(mode_set=True, set=[10001, 10005, 20000], set_height=1, caps={10001: 1})
        self.assertEqual(self.check(world), ("ret", 1))
        self.assertEqual(self.check(dict(world, asset=10002)), ("ret", 0))
        self.assertEqual(self.check(dict(world, set=[])), ("ret", 0))

    def test_fold_stops_on_overflow_and_keeps_wrapped_sum(self):
        world = base_world("fold", pos=0, length=2, init=tool.MAX_I64 - 5, sizes={10000: 1, 10001: 1}, cache=(0, 0))
        outcome = self.check(world)
        self.assertEqual(outcome[:2], ("fold", 0))
        self.assertEqual(outcome[2], (tool.MAX_I64 - 5 + 7) & tool.MASK[8])

    def test_fold_cache_replaces_the_row_read(self):
        world = base_world("fold", pos=0, length=2, init=0, sizes={10001: 2}, row_len=0, prices=tool.PriceTable(), cache=(9, 10001))
        outcome = self.check(dict(world, sizes={10001: 2}, row_len=2))
        self.assertEqual(outcome, ("fold", 1, 18, 2))

    def test_fold_arithmetic_panics(self):
        world = base_world("fold", dex=(1 << 64) // 10000 + 1, pos=0, length=1, init=0, cache=(0, 0))
        self.assertEqual(self.check(world)[0], "panic")

    def test_edge_and_far_families_agree(self):
        for index, world in enumerate(itertools.islice(tool.case_stream(), tool.CASE_PREDICATE + tool.CASE_FOLD, tool.CASE_PREDICATE + tool.CASE_FOLD + 400)):
            self.assertEqual(tool.run_case(self.harness, world), tool.spec_for(world), index)

    def test_wrong_specifications_are_caught(self):
        begin = tool.CASE_PREDICATE + tool.CASE_FOLD + tool.CASE_EDGE - 400
        stream = list(itertools.islice(tool.case_stream(), begin, begin + 1000))
        ran = [tool.run_case(self.harness, world) for world in stream]
        for bug in ("cap_factor_one", "round_cap", "cap_at_least", "total_at_least", "fold_local_1000", "bound_short"):
            self.assertTrue(tool.detects_bug(bug, lambda: zip(stream, ran)), bug)

    def test_corrupted_code_byte_is_caught(self):
        world = base_world(count=0, caps={10001: 100}, sizes={10001: 1}, prices=tool.PriceTable({0: 7, 1: 91, 2: 7}))
        self.assertEqual(self.check(world), ("ret", 1))
        rows = tool.decode_range(self.image, *self.image.exact_fde(tool.PREDICATE))
        jumps = [row for row in rows if row.op == "jcc"]
        killed = 0
        for row in jumps[:12]:
            self.harness.machine.patches = tool.mutate_patch(self.image, row.va, row.size - (2 if row.size == 2 else 5), "branch")
            self.harness.machine.cache.clear()
            if tool.run_case(self.harness, world) != tool.spec_for(world):
                killed += 1
        self.harness.machine.patches = {}
        self.harness.machine.cache.clear()
        self.assertGreater(killed, 3)

    def test_input_controls_all_detected(self):
        rows = tool.input_controls(self.image)
        self.assertGreaterEqual(len(rows), 7)
        self.assertTrue(all(ok for _, ok in rows), rows)

    def test_slot_and_function_bounds(self):
        relative = {slot: addend for slot, kind, addend, _ in self.image.relocations() if kind == 8}
        self.assertEqual(relative[tool.PREDICATE_SLOT], tool.PREDICATE)
        self.assertEqual(self.image.exact_fde(tool.PREDICATE), (0x44883F0, 0x448881F))
        self.assertEqual(self.image.exact_fde(tool.FOLD), (0x37C1480, 0x37C16E8))
        self.assertEqual(self.image.exact_fde(tool.SEARCH), (0x45547E0, 0x4554901))
        with self.assertRaises(tool.EvidenceError):
            self.image.exact_fde(tool.PREDICATE + 1)

    def test_full_analysis_counts(self):
        state = tool.analyse(self.image)
        self.assertEqual(state["mismatches"], 0)
        self.assertGreaterEqual(state["cases"], 10000)
        self.assertGreaterEqual(len(state["controls"]), 30)
        self.assertTrue(all(ok for _, ok in state["controls"]))
        files = tool.render(self.image, state)
        self.assertIn("measure.json", files)


class ExactHelperInputs(unittest.TestCase):
    def test_bool_float_and_bug_spellings_refused(self):
        # signed(True) returned True itself and threshold(True) aliased
        # threshold(1); threshold(100.0) spelled the i64 cap as a float,
        # and a bytes/int bug silently selected the default 0.9 factor.
        for call in (lambda: tool.signed(True),
                     lambda: tool.signed(1.0),
                     lambda: tool.threshold(True),
                     lambda: tool.threshold(100.0),
                     lambda: tool.threshold(100, b"cap_factor_low"),
                     lambda: tool.threshold(100, 1)):
            with self.assertRaises(ValueError):
                call()

    def test_signed_qword_bounds(self):
        # signed() exact-type-checked its word but left it unbounded, so
        # signed(-1) returned -(2**64) - 1 and signed(2**64) returned
        # 2**64 instead of an i64 reinterpretation of a native qword.
        for value in (-1, -(1 << 63), 1 << 64, (1 << 64) + 5):
            with self.assertRaises(ValueError):
                tool.signed(value)
        self.assertEqual(tool.signed(0), 0)
        self.assertEqual(tool.signed((1 << 63) - 1), (1 << 63) - 1)

    def test_exact_helper_inputs_unchanged(self):
        self.assertEqual(tool.signed(1), 1)
        self.assertEqual(tool.signed(1 << 63), -(1 << 63))
        self.assertEqual(tool.signed((1 << 64) - 1), -1)
        self.assertEqual(tool.threshold(1000), 900)
        self.assertEqual(tool.threshold(10), 9)
        self.assertEqual(tool.threshold(100, "cap_factor_low"), 80)
        self.assertEqual(tool.threshold(101, "ceil_cap"), 91)

class DeletedFieldControls(unittest.TestCase):
    def test_deleted_fields_refuse_before_mutating(self):
        # del memory.heap crashed reset() with AttributeError only
        # after the stack was already refilled.
        memory = tool.Memory(None)
        memory.stack[0] = 0
        del memory.heap
        with self.assertRaises(ValueError):
            memory.reset()
        self.assertEqual(memory.stack[0], 0)
        with self.assertRaises(ValueError):
            memory.write(tool.HEAP_BASE, 8, 1)
        memory = tool.Memory(None)
        memory.write(tool.HEAP_BASE, 8, 0x1122334455667788)
        self.assertEqual(memory.read(tool.HEAP_BASE, 8),
                         0x1122334455667788)

    def test_respelled_fields_refuse_before_mutating(self):
        # A str-subclass key hash-equal to a field name is not
        # that field: respelled fields refuse like deleted ones,
        # before any state moves; exact objects are unchanged.
        class _Resp(str):
            pass

        def _respell(obj, field):
            obj.__dict__[_Resp(field)] = obj.__dict__.pop(field)

        memory = tool.Memory(None)
        memory.stack[0] = 0
        _respell(memory, "heap")
        with self.assertRaises(ValueError):
            memory.reset()
        self.assertEqual(memory.stack[0], 0)
        with self.assertRaises(ValueError):
            memory.write(tool.HEAP_BASE, 8, 1)
        memory = tool.Memory(None)
        memory.write(tool.HEAP_BASE, 8, 0x1122334455667788)
        self.assertEqual(memory.read(tool.HEAP_BASE, 8),
                         0x1122334455667788)

class ImageOffsetGuard(unittest.TestCase):
    def test_offset_requires_exact_int_va(self):
        img = object.__new__(tool.Image)
        img.blob = bytes(32)
        img.mapped = [{"address": 0x1000, "offset": 0, "size": 16, "type": 1}]
        self.assertEqual(img.offset(0x1000), 0)
        self.assertEqual(img.offset(0x100F), 15)
        for va in (float(0x1000), True, "4096"):
            with self.assertRaises(ValueError):
                img.offset(va)


class Surrogate0415Test(unittest.TestCase):
    def test_refuses_malformed_input_0415(self):
        # Malformed input passed unchecked, so the outcome carried
        # text that cannot be written as UTF-8 (or died raw)
        # instead of refusing the input itself.
        with self.assertRaisesRegex(ValueError, "exact dict"):
            tool.lookup({10001: 5}, '\ud800')
        with self.assertRaisesRegex(ValueError, "exact dict"):
            tool.lookup({1: 5}, True)
        with self.assertRaisesRegex(ValueError, "exact dict"):
            tool.lookup({10001: 5}, -1)
        self.assertEqual(tool.lookup({10001: 5}, 10001), 5)
        self.assertIsNone(tool.lookup({10001: 5}, 10002))


class Surrogate0515Test(unittest.TestCase):
    def test_refuses_malformed_input_0515(self):
        # Malformed input passed unchecked, so the outcome carried
        # text that cannot be written as UTF-8 (or died raw)
        # instead of refusing the input itself.
        with self.assertRaisesRegex(ValueError, "non-negative"):
            tool.threshold(-100)
        with self.assertRaisesRegex(ValueError, "non-negative"):
            tool.threshold(100, '\ud800')
        self.assertEqual(tool.threshold(100), 90)
        self.assertEqual(tool.threshold(100, "cap_factor_low"), 80)
        self.assertEqual(tool.threshold(101, "ceil_cap"), 91)
        self.assertLess(tool.threshold(tool.MAX_I64), tool.MAX_I64)


class Surrogate0545Test(unittest.TestCase):
    def test_refuses_malformed_input_0545(self):
        # Malformed input passed unchecked, so the outcome carried
        # text that cannot be written as UTF-8 (or died raw)
        # instead of refusing the input itself.
        with self.assertRaisesRegex(ValueError, "qword"):
            tool.to_float('\ud800')
        with self.assertRaisesRegex(ValueError, "qword"):
            tool.to_float(-1)
        with self.assertRaisesRegex(ValueError, "exact float"):
            tool.to_bits('\ud800')
        with self.assertRaisesRegex(ValueError, "height"):
            tool.min_items(-1)
        with self.assertRaisesRegex(ValueError, "count"):
            tool.fit_height('\ud800')
        with self.assertRaisesRegex(ValueError, "count"):
            tool.fit_height(-5)
        with self.assertRaisesRegex(ValueError, "exact bytes"):
            tool.verify_digest('\ud800')
        with self.assertRaisesRegex(ValueError, "exact bytes"):
            tool.verify_digest(b'x', '\ud800')
        self.assertEqual(tool.to_float(tool.to_bits(1.5)), 1.5)
        self.assertEqual(tool.min_items(2), 7)
        self.assertEqual(tool.fit_height(11), 0)
        self.assertEqual(tool.fit_height(12), 1)


class Surrogate0615Test(unittest.TestCase):
    def test_refuses_malformed_input_0615(self):
        # Malformed input passed unchecked, so the outcome carried
        # text that cannot be written as UTF-8 (or died raw)
        # instead of refusing the input itself.
        with self.assertRaisesRegex(ValueError, "Lcg"):
            tool.Lcg('\ud800')
        with self.assertRaisesRegex(ValueError, "Lcg"):
            tool.Lcg(-1)
        with self.assertRaisesRegex(ValueError, "below"):
            tool.Lcg(7).below(0)
        with self.assertRaisesRegex(ValueError, "below"):
            tool.Lcg(7).below(-3)
        with self.assertRaisesRegex(ValueError, "pick"):
            tool.Lcg(7).pick('\ud800')
        with self.assertRaisesRegex(ValueError, "pick"):
            tool.Lcg(7).pick(())
        with self.assertRaisesRegex(ValueError, "describe"):
            tool.describe({'kind': '\ud800'}, ('ret', 1))
        with self.assertRaisesRegex(ValueError, "describe"):
            tool.describe({'kind': 'pred', 'mode_set': False}, ('\ud800', 1))
        with self.assertRaisesRegex(ValueError, "detects_bug"):
            tool.detects_bug('\ud800', lambda: iter(()))
        self.assertEqual(tool.Lcg(7).below(10), tool.Lcg(7).below(10))
        self.assertEqual(tool.Lcg(7).pick((5,)), 5)
        self.assertEqual(tool.describe({'kind': 'pred', 'mode_set': False}, ('ret', 1)), 'pred caps at cap')
        self.assertFalse(tool.detects_bug('cap_factor_low', lambda: iter(())))



class Surrogate0645Test(unittest.TestCase):
    def test_refuses_malformed_input_0645(self):
        # Malformed input passed unchecked, so the outcome carried
        # text that cannot be written as UTF-8 (or died raw)
        # instead of refusing the input itself.
        _w = {'kind': 'pred', 'dex': 0, 'count': 0, 'row_len': 0, 'prices': {}, 'sizes': {}, 'caps': {}, 'mode_set': False, 'set': [], 'total': 1000, 'asset': 1}
        class _Rng:
            def below(self, bound):
                return 0
            def pick(self, items):
                return items[0]
            def next(self):
                return 0
        with self.assertRaisesRegex(ValueError, "spec_fold"):
            tool.spec_fold(_w, -1, 0, 0, (0, 0))
        with self.assertRaisesRegex(ValueError, "spec_fold"):
            tool.spec_fold(_w, 0, 0, 0, ('\ud800', 0))
        with self.assertRaisesRegex(ValueError, "spec_fold"):
            tool.spec_fold(_w, 0, 0, 0, (0, 0), bug='\ud800')
        with self.assertRaisesRegex(ValueError, "spec_pred"):
            tool.spec_pred(_w, bug='bogus_bug')
        with self.assertRaisesRegex(ValueError, "spec_for"):
            tool.spec_for(dict(_w, kind='\ud800'))
        with self.assertRaisesRegex(ValueError, "pick_value"):
            tool.pick_value(_Rng(), ('\ud800',))
        with self.assertRaisesRegex(ValueError, "pick_value"):
            tool.pick_value(_Rng(), (5,), small=0)
        with self.assertRaisesRegex(ValueError, "label_for"):
            tool.label_for(dict(_w, kind='\ud800'))
        with self.assertRaisesRegex(ValueError, "label_for"):
            tool.label_for(dict(_w, asset=-1))
        self.assertEqual(tool.spec_fold(_w, 0, 0, 0, (0, 0)), ('fold', 1, 0, 0))
        self.assertEqual(tool.spec_pred(_w), ('ret', 0))
        self.assertEqual(tool.spec_for(_w), ('ret', 0))
        self.assertEqual(tool.pick_value(_Rng(), (5,)), 5)
        self.assertEqual(tool.label_for(_w), 'pred caps asset=1')



class Surrogate0715Test(unittest.TestCase):
    def test_refuses_malformed_input_0715(self):
        # Malformed input passed unchecked, so the outcome carried
        # text that cannot be written as UTF-8 (or died raw)
        # instead of refusing the input itself.
        class _Harness:
            def run(self, w):
                return ('ret', 0)
        class _Img:
            blob = bytes(32)
            def exact_fde(self, va):
                return va, va
            def offset(self, va):
                return 0
        with self.assertRaisesRegex(ValueError, "make_world"):
            tool.make_world(tool.Lcg(1), '\ud800')
        with self.assertRaisesRegex(ValueError, "make_world"):
            tool.make_world('\ud800', 'pred')
        with self.assertRaisesRegex(ValueError, "make_edge"):
            tool.make_edge('\ud800')
        with self.assertRaisesRegex(ValueError, "run_case"):
            tool.run_case(_Harness(), '\ud800')
        with self.assertRaisesRegex(ValueError, "run_case"):
            tool.run_case(_Harness(), {'kind': '\ud800'})
        with self.assertRaisesRegex(ValueError, "group_rows"):
            tool.group_rows(_Img(), '\ud800')
        with self.assertRaisesRegex(ValueError, "group_rows"):
            tool.group_rows(_Img(), -1)
        self.assertEqual(tool.make_world(tool.Lcg(1), 'pred')['kind'], 'pred')
        self.assertEqual(tool.make_edge(tool.Lcg(2))['kind'], 'pred')
        self.assertEqual(tool.run_case(_Harness(), {'kind': 'pred'}), ('ret', 0))
        self.assertEqual(tool.group_rows(_Img(), 5), (5, 5, []))



class Surrogate0745Test(unittest.TestCase):
    def test_refuses_malformed_input_0745(self):
        # Malformed input passed unchecked, so the outcome carried
        # text that cannot be written as UTF-8 (or died raw)
        # instead of refusing the input itself.
        with self.assertRaisesRegex(ValueError, "make_far"):
            tool.make_far(tool.Lcg(1), '\ud800')
        with self.assertRaisesRegex(ValueError, "make_far"):
            tool.make_far('\ud800', 'pred')
        with self.assertRaisesRegex(ValueError, "input_controls"):
            tool.input_controls('\ud800')
        with self.assertRaisesRegex(ValueError, "mutation_targets_for"):
            tool.mutation_targets_for(None, '\ud800')
        self.assertEqual(tool.make_far(tool.Lcg(3), 'fold')['kind'], 'fold')
        self.assertEqual(tool.mutation_targets_for(None, []), [])



class Surrogate0815Test(unittest.TestCase):
    def test_refuses_malformed_input_0815(self):
        # Malformed input passed unchecked, so the outcome carried
        # text that cannot be written as UTF-8 (or died raw)
        # instead of refusing the input itself.
        class _Machine:
            def __init__(self):
                self.step_limit = 0
                self.patches = {}
                self.cache = {}
        class _Harness:
            def __init__(self):
                self.machine = _Machine()
        class _Img:
            def __init__(self):
                self.blob = tool.struct.pack("<d", 1.5)
                self.mapped = []
            def text_bytes(self):
                return 0, b""
            def exact_fde(self, start):
                return start, start
            def offset(self, va):
                return 0
        _img = _Img()
        with self.assertRaisesRegex(ValueError, "analyse"):
            tool.analyse('\ud800')
        with self.assertRaisesRegex(ValueError, "analyse"):
            tool.analyse(_img, full='\ud800')
        with self.assertRaisesRegex(ValueError, "run_mutants"):
            tool.run_mutants(_img, _Harness(), '\ud800')
        with self.assertRaisesRegex(ValueError, "run_mutants"):
            tool.run_mutants(_img, _Harness(), {1: ['\ud800']})
        with self.assertRaisesRegex(ValueError, "run_mutants"):
            tool.run_mutants(_img, '\ud800', {})
        with self.assertRaisesRegex(ValueError, "slot_loads"):
            tool.slot_loads(_img, '\ud800')
        with self.assertRaisesRegex(ValueError, "slot_loads"):
            tool.slot_loads(_img, -1)
        with self.assertRaisesRegex(ValueError, "step_name_sites"):
            tool.step_name_sites('\ud800')
        with self.assertRaisesRegex(ValueError, "read_double"):
            tool.read_double(_img, '\ud800')
        with self.assertRaisesRegex(ValueError, "read_double"):
            tool.read_double('\ud800', 0)
        self.assertEqual(tool.run_mutants(_img, _Harness(), {}), [])
        self.assertEqual(tool.slot_loads(_img, 0x123), [])
        self.assertEqual(tool.step_name_sites(_img), [])
        self.assertEqual(tool.read_double(_img, 0), 1.5)



class Surrogate0815Test_pr17461(unittest.TestCase):
    def test_refuses_malformed_input_0815(self):
        # Malformed input passed unchecked, so the outcome carried
        # text that cannot be written as UTF-8 (or died raw)
        # instead of refusing the input itself.
        class _Img:
            def __init__(self):
                self.blob = tool.struct.pack("<dddd", 0.9, 0.0, 2.0 ** 63, 2.0 ** 63 - 1024)
                self.mapped = []
            def relocations(self):
                return [(tool.PREDICATE_SLOT, 8, tool.PREDICATE, 0)]
            def location(self, slot, relative):
                return "src.rs", 1, 2
            def fde(self, va):
                return va, va
            def text_bytes(self):
                return 0, b""
            def offset(self, va):
                return {tool.CAP_FACTOR: 0, tool.INF_WORD: 8, tool.CLAMP_TOP: 16, tool.CLAMP_LOW: 24}[va]
        _state = {"functions": [], "cases": 0, "mismatches": 0, "first_mismatch": "",
                   "instructions_stepped": 0, "outcomes": {}, "controls": [],
                   "results": [], "samples": []}
        with self.assertRaisesRegex(ValueError, "evidence_for"):
            tool.evidence_for(_Img(), '\ud800')
        with self.assertRaisesRegex(ValueError, "evidence_for"):
            tool.evidence_for('\ud800', _state)
        with self.assertRaisesRegex(ValueError, "render"):
            tool.render(_Img(), dict(_state, samples=['\ud800']))
        with self.assertRaisesRegex(ValueError, "render"):
            tool.render(_Img(), dict(_state, results=['\ud800']))
        with self.assertRaisesRegex(ValueError, "write_outputs"):
            tool.write_outputs('\ud800', {})
        with self.assertRaisesRegex(ValueError, "write_outputs"):
            tool.write_outputs('', {})
        with self.assertRaisesRegex(ValueError, "write_outputs"):
            tool.write_outputs('.', {'\ud800': 'x'})
        with self.assertRaisesRegex(ValueError, "write_outputs"):
            tool.write_outputs('.', {'a.txt': '\ud800'})
        with self.assertRaisesRegex(ValueError, "main"):
            tool.main(['\ud800'])
        with self.assertRaisesRegex(ValueError, "main"):
            tool.main(['--out', '\ud800'])
        with self.assertRaisesRegex(ValueError, "main"):
            tool.main('--out')
        with self.assertRaises(SystemExit) as _help:
            tool.main(['--help'])
        self.assertEqual(_help.exception.code, 0)
        _evidence, _rows = tool.evidence_for(_Img(), _state)
        self.assertEqual(_rows, [])
        self.assertEqual(_evidence["doubles"]["cap_factor"], 0.9)
        self.assertIn("evidence.json", tool.render(_Img(), _state))
        self.assertIsNone(tool.write_outputs('.', {}))


if __name__ == "__main__":
    unittest.main()
