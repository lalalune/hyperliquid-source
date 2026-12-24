import copy
import hashlib
import json
import math
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import quantities_price_map_115 as tool  # noqa: E402


class SpecTests(unittest.TestCase):
    """Properties of the independent specification; no binary needed."""

    def test_round_reference(self):
        self.assertEqual(tool.round_ref(0.5), 1.0)
        self.assertEqual(tool.round_ref(2.5), 3.0)
        self.assertEqual(tool.round_ref(0.49999999999999994), 0.0)
        self.assertEqual(tool.round_ref(-1.5), -2.0)
        self.assertTrue(math.isinf(tool.round_ref(float("inf"))))
        self.assertTrue(math.isnan(tool.round_ref(float("nan"))))

    def test_saturating_cast(self):
        self.assertEqual(tool.saturate_u64(-3.0), 0)
        self.assertEqual(tool.saturate_u64(1.8446744073709552e19), tool.U64)
        self.assertEqual(tool.saturate_u64(1.844674407370955e19), 18446744073709549568)
        self.assertEqual(tool.saturate_u64(7.0), 7)

    def test_early_outs(self):
        case = tool.simple_case(5, 1.0, flag=1)
        self.assertEqual(tool.spec(case)[0], ("ret", 0x101))
        case = tool.simple_case(5, 1.0, o378=tool.NICHE)
        self.assertEqual(tool.spec(case)[0], ("ret", 0x19E))
        case = tool.simple_case(5, 1.0, o408=tool.NICHE + 1, flag=1)
        self.assertEqual(tool.spec(case)[0], ("ret", 0x19E), "the option words are tested before the flag")

    def test_index_past_count_is_unwrap_panic(self):
        self.assertEqual(tool.spec(tool.simple_case(5, 1.0, index=1))[0], ("panic", "unwrap"))

    def test_scale_factor_names(self):
        base = tool.simple_case(5, 7.0, 3, name=b"HYPE", rows=2, asset=1)
        first = base["markets"][0]
        self.assertEqual(tool.scale_factor(base, 1, first), 1.0)
        base["rows"][1] = (b"HYPD", 3)
        self.assertEqual(tool.scale_factor(base, 1, first), 7.0)
        other = tool.simple_case(5, 7.0, 3, name=b"PURR", rows=2, asset=1, dex=1)
        self.assertEqual(tool.scale_factor(other, 1, other["markets"][0]), 7.0, "the names matter only for dex 0")

    def test_factor_is_rebuilt_with_two_adds(self):
        case = tool.simple_case(5, 1e-12)
        self.assertEqual(tool.scale_factor(case, 0, case["markets"][0]), (1e-12 - 1.0) + 1.0)
        self.assertNotEqual(tool.scale_factor(case, 0, case["markets"][0]), 1e-12, "the two adds lose low bits of the factor")

    def test_inf_product_clamps_to_zero_then_one(self):
        events = tool.spec(tool.simple_case(1, float("inf"), 6))[1]
        insert = [event for event in events if event[0] == "insert"][0]
        self.assertEqual(insert[2], tool.pack_decimal(*tool.decimal_of(1.0)))

    def test_generator_is_deterministic(self):
        self.assertEqual(repr(tool.make_case(2, 17)), repr(tool.make_case(2, 17)))
        self.assertNotEqual(repr(tool.make_case(2, 17)), repr(tool.make_case(2, 18)))

    def test_tree_shapes(self):
        self.assertTrue(tool.tree_fits(11, 0))
        self.assertFalse(tool.tree_fits(12, 0))
        self.assertTrue(tool.tree_fits(40, 1))


class ByteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = tool.load_image()
        cls.harness = tool.Harness(cls.image)
        cls.directed = tool.directed()

    def test_directed_cases_agree(self):
        for number, case in enumerate(self.directed):
            self.assertIsNone(tool.judge(self.harness, case), "directed %d" % number)

    def test_generated_cases_agree(self):
        for variant in (1, 2, 3, 4):
            for number in range(150):
                self.assertIsNone(tool.judge(self.harness, tool.make_case(variant, number)), "%d.%d" % (variant, number))

    def test_wrong_specification_is_caught(self):
        case = tool.simple_case(12345, 7.0, 3, name=b"HYPE", rows=2, asset=1)
        original = tool.scale_factor
        try:
            tool.scale_factor = lambda c, a, f: (c["factor"] - 1.0) + 1.0
            self.assertIsNotNone(tool.judge(self.harness, case), "ignoring the HYPE special case must differ")
        finally:
            tool.scale_factor = original
        self.assertIsNone(tool.judge(self.harness, case))

    def test_wrong_rounding_is_caught(self):
        case = tool.simple_case(5, 0.5, 0)
        original = tool.round_ref
        try:
            tool.round_ref = lambda x: math.floor(x)
            self.assertIsNotNone(tool.judge(self.harness, case))
        finally:
            tool.round_ref = original

    def test_mutated_bytes_are_caught(self):
        pool = tool.directed()
        start, _ = tool.root_extent(self.image)
        found = {(address, kind): patch for address, kind, patch in tool.mutants(self.image)}
        for key in ((0x55BE0EB, "jcc"), (0x55BE176, "imm")):
            if key in found:
                self.assertIsNotNone(tool.kill_mutant(self.image, found[key], pool), key)
        some = [item for item in tool.mutants(self.image) if item[1] == "jcc"][:12]
        self.assertTrue(some)
        for address, kind, patch in some:
            with self.subTest(address=hex(address)):
                self.assertIsNotNone(tool.kill_mutant(self.image, patch, pool + [tool.make_case(1, n) for n in range(40)]))

    def test_unpatched_root_survives_the_pool(self):
        self.assertIsNone(tool.kill_mutant(self.image, {}, tool.directed()))

    def test_machine_events_for_a_known_case(self):
        case = tool.simple_case(12345, 1.0, 3)
        outcome, events = self.harness.run(case)
        self.assertEqual(outcome, ("ret", None))
        names = [event[0] for event in events]
        self.assertEqual(names, ["drop", "drop", "price", "drop", "insert", "final"])
        self.assertEqual(events[4][1], 0)
        self.assertEqual(events[4][2], tool.pack_decimal(*tool.decimal_of(12.345)))

    def test_digest_mismatch_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            damaged = pathlib.Path(folder) / "node"
            data = bytearray(tool.BINARY.read_bytes())
            data[0x1000] ^= 1
            damaged.write_bytes(bytes(data))
            with self.assertRaises(tool.EvidenceError):
                tool.load_image(damaged)

    def test_out_of_range_address_is_refused(self):
        with self.assertRaises(tool.EvidenceError):
            self.image.offset(0x10)
        with self.assertRaises(tool.EvidenceError):
            self.image.exact_fde(tool.ROOT_FN + 1)

    def test_root_extent_is_the_fde(self):
        self.assertEqual(tool.root_extent(self.image), (0x55BE0D0, 0x55BE981))


class RegenerationTests(unittest.TestCase):
    def test_small_build_is_deterministic_and_counts_every_mutant(self):
        with tempfile.TemporaryDirectory() as one, tempfile.TemporaryDirectory() as two:
            first = tool.build(pathlib.Path(one), (60, 30, 30, 30), 3)
            second = tool.build(pathlib.Path(two), (60, 30, 30, 30), 3)
            self.assertEqual(first, second)
            for name in ("cases.tsv", "controls.tsv", "equivalent-mutants.tsv", "outcomes.tsv", "measure.json"):
                self.assertEqual((pathlib.Path(one) / name).read_bytes(), (pathlib.Path(two) / name).read_bytes(), name)
            measure = json.loads((pathlib.Path(one) / "measure.json").read_text())
            self.assertEqual(measure["negative_detected"] + measure["equivalent"] + measure["unexplained"], measure["negative_controls"])
            self.assertEqual(measure["unexplained"], 0)
            rows = (pathlib.Path(one) / "controls.tsv").read_text().splitlines()
            self.assertEqual(len(rows) - 1, measure["negative_controls"])
            self.assertNotIn("SURVIVED", "\n".join(rows))

    def test_no_server_paths_in_the_tool(self):
        text = pathlib.Path(tool.__file__).read_text()
        for prefix in ("/" + name + "/" for name in ("home", "mnt", "srv", "root", "tmp", "opt", "var", "etc")):
            self.assertNotIn(prefix, text)
        self.assertEqual(hashlib.sha256(tool.BINARY.read_bytes()).hexdigest(), tool.SHA256)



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
        self.assertEqual(tool.fdiv(1.0, 2.0), 0.5)
        self.assertEqual(tool.sse_arith('add', 0, 0), 0)
        self.assertEqual(tool.to_float(0), 0.0)
        self.assertEqual(tool.to_bits(1.0), 0x3FF0000000000000)
        self.assertEqual(tool.pack_decimal(0, 0, 0), bytes(16))
        self.assertEqual(tool.tree_capacity(0), 11)
        self.assertTrue(tool.tree_fits(11, 0))
        self.assertEqual(tool.lookup({'kind': 'ring', 'items': {1: 2}}, 1), 2)
        self.assertEqual(tool.round_ref(0.5), 1.0)
        self.assertEqual(tool.saturate_u64(7.0), 7)
        for fn, args in ((tool.fdiv, (Real(1.0), 2.0)),
                         (tool.fdiv, (1.0, True)),
                         (tool.sse_arith, (Text('add'), 0, 0)),
                         (tool.sse_arith, ('add', Va(0), 0)),
                         (tool.sse_arith, ('add', 0, True)),
                         (tool.to_float, (True,)),
                         (tool.to_float, (Va(0),)),
                         (tool.to_bits, (True,)),
                         (tool.to_bits, (Real(1.0),)),
                         (tool.pack_decimal, (True, 0, 0)),
                         (tool.pack_decimal, (0, Va(0), 0)),
                         (tool.pack_decimal, (0, 0, True)),
                         (tool.tree_capacity, (True,)),
                         (tool.tree_capacity, (Va(0),)),
                         (tool.tree_children, (True, 1)),
                         (tool.tree_children, (40, True)),
                         (tool.lookup, (Map({'kind': 'ring', 'items': {1: 2}}), 1)),
                         (tool.lookup, ({'kind': 'ring', 'items': {1: 2}}, True)),
                         (tool.round_ref, (True,)),
                         (tool.round_ref, (Real(0.5),)),
                         (tool.saturate_u64, (True,)),
                         (tool.saturate_u64, (Real(7.0),))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)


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



def _pinned_constants_refused_1245():
    # SAT_LIMIT/CLAMP_TOP rebound saturated prices, ROUND_BIAS/POW10
    # rebound respaced rounding, HYPE/PURR rebound changed scale
    # exemptions, geometry rebound changed tree capacity, subject/slot
    # addresses rebound attested other bodies and panic sites, MASK/U64
    # rebound moved word bounds, SHA256 rebound moved the identity; any
    # name deleted crashed raw or passed unchecked.
    import quantities_price_map_115 as mod
    names = ('SHA256', 'MASK', 'SIGN', 'STACK_MARK', 'STACK_TOP',
             'STACK_SIZE', 'HEAP_BASE', 'HEAP_SIZE', 'RETURN_SENTINEL',
             'POISON', 'STEP_LIMIT', 'MUTANT_STEP_LIMIT', 'OVERLAY_LOW',
             'MARK_BASE', 'QUIET_BIT', 'INDEFINITE', 'GROUP1', 'SHIFTS',
             'ROOT_FN', 'BTREE_SEARCH', 'RING_SEARCH', 'KERNEL',
             'ROUND_FN', 'INSERT', 'NEXT_STAGE', 'DROP_A', 'DROP_B',
             'DROP_C', 'DROP_VEC', 'DYING_NEXT', 'DIRECT_STUBS',
             'SLOT_FREE', 'SLOT_PRICE', 'SLOT_ROUND', 'SLOT_MUL',
             'SLOT_ADD', 'SLOT_ASSERT', 'SLOT_INDEX', 'SLOT_UNWRAP',
             'SLOTS', 'PANIC_KIND', 'SITE_ENTRY_A', 'SITE_ENTRY_B',
             'SITE_FREE', 'SITE_NEXT', 'SITE_PRICE', 'SITE_DROP_OK',
             'SITE_INSERT', 'SITE_DROP_ERR', 'SITE_FINAL', 'NICHE', 'U64',
             'MARKET_SIZE', 'KEY_STRIDE', 'ROW_SIZE', 'HYPE', 'PURR',
             'POW10', 'ROUND_BIAS', 'SAT_LIMIT', 'CLAMP_TOP', 'H', 'CTX',
             'OUT', 'ARG', 'TAIL', 'MARKETS', 'ROWS', 'NAMES', 'ARG_BUF',
             'RING', 'NODES', 'USED', 'LEAF_KEYS', 'KEYS_AT', 'VALUES_AT',
             'LEN_AT', 'CHILDREN_AT', 'LEAF_SIZE', 'NODE_SIZE',
             'NAME_POOL', 'DEC_POOL')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.saturate_u64(1.5)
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
        mod.SLOTS = ()
        try:
            refused()
        finally:
            mod.SLOTS = saved['SLOTS']
        del mod.SAT_LIMIT
        try:
            refused()
        finally:
            mod.SAT_LIMIT = saved['SAT_LIMIT']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.saturate_u64(1.5) == 1
    assert mod.saturate_u64(-3.0) == 0
    assert mod.round_ref(0.5) == 1.0
    assert mod.round_ref(2.5) == 3.0
    assert mod.tree_capacity(0) == 11
    assert mod.tree_capacity(1) == 143
    assert mod.signed_ok(-1) == mod.U64
    assert mod.to_float(0x3FF0000000000000) == 1.0
    assert mod.LEAF_KEYS == 11


class PinnedConstantsRefused1245(unittest.TestCase):
    def test_pinned_constants_refused_1245(self):
        _pinned_constants_refused_1245()

if __name__ == "__main__":
    unittest.main()
