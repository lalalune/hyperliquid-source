import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re8_quorum_count115 as t  # noqa: E402


SHARED = {}


def shared():
    if not SHARED:
        SHARED["image"] = t.load_image()
        SHARED["cases"] = list(t.all_cases())
    return SHARED


class QuorumCount115(unittest.TestCase):
    def setUp(self):
        self.image = shared()["image"]
        self.cases = shared()["cases"]

    def sample(self, step, offset=0):
        return [(i, self.cases[i]) for i in range(offset, len(self.cases), step)]

    def test_wrong_digest_rejected(self):
        with self.assertRaises(t.EvidenceError):
            t.load_image(t.BINARY, "0" * 64)

    def test_function_bounds(self):
        self.assertEqual(self.image.exact_fde(t.QUORUM), (0x595BC40, 0x595C268))
        self.assertEqual([self.image.exact_fde(a)[1] - a for a in (0x4D3E1A0, 0x4E44C00, 0x4E406F0, 0x5138730, 0x57F54E0)], [365, 515, 669, 534, 459])
        with self.assertRaises(t.EvidenceError):
            self.image.exact_fde(t.QUORUM + 1)
        with self.assertRaises(t.EvidenceError):
            self.image.offset(0x10)

    def test_case_set_size_and_groups(self):
        self.assertGreaterEqual(len(self.cases), 10000)
        kinds = {kind for kind, _ in self.cases}
        self.assertEqual(kinds, {"fraction_grid", "random_trees", "precheck_value", "signer_root_null", "stake_root_null", "u64_rounding",
                         "stake_quorum_tree_boundary", "stake_quorum_tree_wide", "stake_quorum_tree_small",
                         "stake_quorum_ring_boundary", "stake_quorum_ring_wide", "stake_quorum_ring_small"})

    def test_bytes_match_rule_list_on_a_sample(self):
        lookup = t.Quorum(self.image)
        for index, (kind, world) in self.sample(41):
            got, want = t.run_case(lookup, world)
            self.assertEqual(got, want, "case %d %s" % (index, kind))

    def test_fraction_table(self):
        table = {0x0: None, 0x8000000000000000: None, 0x3FE0000000000000: 0.5, 0x3FECCCCCCCCCCCCD: 0.7, 0x3FF0000000000000: 0.7,
                 0x7FF0000000000000: 1.0, 0xFFF0000000000000: 1.0, 0x7FF8000000000000: 1.0, 0xBFF0000000000000: None,
                 0x7FEFFFFFFFFFFFFF: 0.7, 0x1: 5e-324, 0xFFEFFFFFFFFFFFFF: None}
        for bits, want in table.items():
            self.assertEqual(t.effective_fraction(bits), want, hex(bits))

    def test_precheck_false_reads_nothing_else(self):
        lookup = t.Quorum(self.image)
        world = t.make_world(5, 3, 1, 12, 0x3FE0000000000000, 12, pre=0x100)
        got, want = t.run_case(lookup, world)
        self.assertEqual(got, (0, (("pre", t.STAKES_AT, t.SIGNERS_AT),)))
        self.assertEqual(got, want)

    def test_strict_comparison_at_the_boundary(self):
        lookup = t.Quorum(self.image)
        base = t.make_world(7, 3, 0, 12, 0x3FE0000000000000, 6)  # 3 signers of 12, total 6: 3 > 0.5 * 6 is false
        self.assertEqual(lookup.run(base)[0], 0)
        self.assertEqual(lookup.run(dict(base, total=5))[0], 1)

    def test_stub_calls_in_order(self):
        lookup = t.Quorum(self.image)
        world = t.make_world(11, 2, 1, 40, 0x3FE0000000000000, 40)
        got, _ = t.run_case(lookup, world)
        self.assertEqual(got[1][0], ("pre", t.STAKES_AT, t.SIGNERS_AT))
        self.assertTrue(all(item[0] == "cmp" for item in got[1][1:]))
        self.assertGreater(len(got[1]), 3)

    def test_rule_list_flaws_all_detected(self):
        lookup = t.Quorum(self.image)
        for flaw, detected, where in t.flaw_rows(self.cases, self.image):
            self.assertTrue(detected, flaw)

    def killed(self, patch, step=23, pick=None):
        lookup = t.Quorum(self.image, patch)
        lookup.machine.step_limit = 60000
        rows = self.sample(step) if pick is None else [(i, c) for i, c in enumerate(self.cases) if pick(c[1])][:12]
        for index, (kind, world) in rows:
            try:
                got, want = t.run_case(lookup, world)
            except t.CAUGHT:
                return True
            if got != want:
                return True
        return False

    def test_condition_flip_after_precheck_is_detected(self):
        row = self.image.blob[self.image.offset(0x595BC65)]
        self.assertEqual(row, 0x74)  # je after test %al,%al
        self.assertTrue(self.killed({0x595BC65: 0x75}))

    def test_unedited_bytes_are_not_flagged(self):
        self.assertFalse(self.killed({}, 97))

    def test_clamp_constant_edit_is_detected(self):
        # the compare against 0x7fefffffffffffff: flip the low immediate byte of the movabs
        at = 0x595BC84
        edge = lambda world: world["frac"] & 0x7FFFFFFFFFFFFFFF == 0x7FEFFFFFFFFFFFFF
        self.assertTrue(self.killed({at: self.image.blob[self.image.offset(at)] ^ 1}, pick=edge))

    def test_damaged_layouts_are_detected(self):
        for job in (("set", "koff"), ("set", "length"), ("argument", "fraction"), ("argument", "stake_total")):
            t.STATE.update(image=self.image, cases=self.cases, layout_cases=[i for i, _ in self.sample(53)])
            self.assertTrue(t.layout_task(job)[2], job)

    def test_signer_root_null_ignores_the_length_word(self):
        lookup = t.Quorum(self.image)
        world = t.make_world(13, 4, 0, 12, 0x3FE0000000000000, 12)
        a = lookup.run(dict(world, a_null=3, alen=2))
        b = lookup.run(dict(world, a_null=3, alen=40))
        self.assertEqual(a, b)
        self.assertEqual(a[0], 0)

    def test_range_controls_all_refused(self):
        for name, detected in t.range_controls(self.image):
            self.assertTrue(detected, name)

    def test_fixture_tree_check_refuses_a_wrong_order(self):
        lookup = t.Quorum(self.image)
        lookup.prepare(self.cases[0][1])
        with self.assertRaises(t.EvidenceError):
            lookup.check_set(0, 0, [b"b" * 20, b"a" * 20])


class StakeQuorum115(unittest.TestCase):
    def setUp(self):
        self.image = shared()["image"]
        self.keys = sorted(t.address(n) for n in range(30, 36))

    def world(self, values, signers, form="tree"):
        keys = self.keys
        return dict(t.make_world(21, 0, 0, 6, 0, 6), A=tuple(signers), B=tuple(keys), total=6, stake_map=tuple(zip(keys, values)),
                    stake_form=form, ring_head=3, ring_spare=2)

    def test_exactly_two_thirds_fails_and_one_more_passes(self):
        lookup = t.Quorum(self.image)
        for form in ("tree", "ring"):
            equal = self.world((2, 2, 1, 1, 0, 0), self.keys[:2], form)  # signed 4, total 6: 12 > 12 is false
            more = self.world((3, 2, 1, 1, 0, 0), self.keys[:2], form)  # signed 5, total 7: 15 > 14
            self.assertEqual(lookup.run(equal)[0], 0, form)
            self.assertEqual(lookup.run(more)[0], 1, form)
            self.assertEqual(t.run_case(lookup, more)[0], t.run_case(lookup, more)[1], form)

    def test_sums_saturate_at_u64_max(self):
        top = (1 << 64) - 1
        self.assertEqual(t.saturating_sum([top, 5]), top)
        self.assertNotEqual(t.saturating_sum([top, 5], "wrapping_sums"), top)
        lookup = t.Quorum(self.image)
        world = self.world((top, top, top, 0, 0, 0), self.keys[:2])
        got, want = t.run_case(lookup, world)
        self.assertEqual(got, want)

    def test_ring_and_tree_forms_agree(self):
        lookup = t.Quorum(self.image)
        for values, signers in (((5, 4, 3, 2, 1, 0), 3), ((1, 1, 1, 1, 1, 1), 5), ((0, 0, 0, 0, 0, 9), 6), ((7, 0, 0, 0, 0, 0), 1)):
            tree = self.world(values, self.keys[:signers], "tree")
            ring = dict(tree, stake_form="ring")
            self.assertEqual(lookup.run(tree)[0], lookup.run(ring)[0], values)

    def test_every_ring_head_position_matches_the_rule_list(self):
        lookup = t.Quorum(self.image)
        for head in range(0, 9):
            for spare in (0, 1, 3):
                world = dict(self.world((4, 3, 2, 1, 1, 1), self.keys[1:4], "ring"), ring_head=head, ring_spare=spare)
                got, want = t.run_case(lookup, world)
                self.assertEqual(got, want, (head, spare))

    def test_nonfinite_fraction_means_one(self):
        lookup = t.Quorum(self.image)
        keys = self.keys
        base = dict(t.make_world(31, 6, 0, 6, 0, 6), pre=1)
        # six of six signers found, total 6: 6 > f * 6 holds for every finite f up to 0.7 but not for 1.0
        for bits, want in ((0x7FF0000000000000, 0), (0xFFF8000000000000, 0), (0x3FE0000000000000, 1), (0xBFF0000000000000, 1)):
            self.assertEqual(lookup.run(dict(base, frac=bits))[0], want, hex(bits))

    def test_u64_total_is_converted_with_one_rounding(self):
        lookup = t.Quorum(self.image)
        total = (1 << 60) + 3
        bits = t.to_bits(3.0 / float(total))
        world = dict(t.make_world(33, 3, 0, 6, bits, total), pre=1)
        got, want = t.run_case(lookup, world)
        self.assertEqual(got, want)
        self.assertEqual(want[0], int(3.0 > t.to_float(bits) * float(total)))

    def test_unlisted_signers_add_nothing(self):
        lookup = t.Quorum(self.image)
        outsider = t.address(999)
        world = self.world((1, 1, 1, 0, 0, 0), [outsider])
        self.assertEqual(lookup.run(world)[0], 0)



class DeletedFieldControls(unittest.TestCase):
    def test_deleted_fields_refuse_before_mutating(self):
        # del memory.heap crashed reset() with AttributeError only
        # after the stack was already refilled.
        memory = t.Memory(None)
        memory.stack[0] = 0
        del memory.heap
        with self.assertRaises(ValueError):
            memory.reset()
        self.assertEqual(memory.stack[0], 0)
        with self.assertRaises(ValueError):
            memory.write(t.HEAP_BASE, 8, 1)
        memory = t.Memory(None)
        memory.write(t.HEAP_BASE, 8, 0x1122334455667788)
        self.assertEqual(memory.read(t.HEAP_BASE, 8),
                         0x1122334455667788)


if __name__ == "__main__":
    unittest.main()


class SpecCaseDomains(unittest.TestCase):
    """Spec-only: out-of-domain case spellings must refuse, not alias a different fixture run."""

    def shapes(self, world):
        signers, stakes = world["A"], world["B"]
        shape_a = (tuple(signers), ()) if signers else None
        if not stakes:
            shape_b = None
        elif len(stakes) <= 11:
            shape_b = (tuple(stakes), ())
        else:
            mid = len(stakes) // 2
            shape_b = ((stakes[mid],), ((tuple(stakes[:mid]), ()), (tuple(stakes[mid + 1:]), ())))
        return shape_a, shape_b

    def spec(self, world, flaw=None, shape_a=None, shape_b=None):
        a, b = self.shapes(world)
        return t.spec_quorum(world, a if shape_a is None else shape_a, b if shape_b is None else shape_b, flaw)

    def base(self):
        return t.make_world(7, 3, 0, 12, 0x3FE0000000000000, 6)

    def stake_world(self, entries, **over):
        k1, k2 = t.address(101), t.address(202)
        world = dict(shape=3, A=(k1,), B=(k1, k2), frac=0, total=2, pre=1,
                     stake_map=tuple(entries), stake_form="tree", ring_head=0, ring_spare=0)
        world.update(over)
        return world

    def test_total_must_be_a_u64_word(self):
        for total in (-1, 1 << 64, True, 1.5):
            with self.assertRaises(ValueError):
                self.spec(dict(self.base(), total=total))

    def test_fraction_and_precheck_words_are_exact(self):
        for over in (dict(frac=0.5), dict(frac=(1 << 64) + 0x3FE0000000000000), dict(pre=-1), dict(pre=True)):
            with self.assertRaises(ValueError):
                self.spec(dict(self.base(), **over))
        with self.assertRaises(ValueError):
            t.effective_fraction(-1)

    def test_stakes_must_pack_as_u64_words(self):
        k1, k2 = t.address(101), t.address(202)
        for entries in ([(k1, -5)], [(k1, 1 << 64)], [(k1, 100), (k1, 100), (k2, 90)], [(k1, True)]):
            with self.assertRaises(ValueError):
                self.spec(self.stake_world(entries))
        with self.assertRaises(ValueError):
            t.saturating_sum([-5])

    def test_unknown_flaw_refuses_instead_of_aliasing_baseline(self):
        with self.assertRaises(ValueError):
            self.spec(self.base(), "at_leastt")
        self.assertNotEqual(self.spec(self.base(), "at_least"), self.spec(self.base()))

    def test_malformed_shapes_refuse(self):
        world = self.base()
        a, b = self.shapes(world)
        mid = world["B"][5]
        bad_shapes = [((mid,), (((world["B"][0],), ()),)), (tuple(world["B"]), ()), ((world["B"][0],), ())]
        for bad in bad_shapes:
            with self.assertRaises(ValueError):
                t.spec_quorum(world, a, bad)
        with self.assertRaises(ValueError):
            t.spec_quorum(world, b, b)

    def test_keys_must_be_20_bytes(self):
        world = dict(self.base(), A=(bytes(19),))
        with self.assertRaises(ValueError):
            t.spec_quorum(world, ((bytes(19),), ()), self.shapes(self.base())[1])

    def test_fixture_fields_the_spec_ignores_are_checked(self):
        k1 = t.address(101)
        for world in (dict(self.base(), a_null="x"), dict(self.base(), a_null=8), dict(self.base(), alen=999),
                      self.stake_world([(k1, 5)], stake_form="tre"),
                      self.stake_world([(k1, 5)], stake_form="ring", ring_spare=-2)):
            with self.assertRaises(ValueError):
                self.spec(world)

    def test_honest_cases_unchanged(self):
        self.assertEqual(self.spec(self.base())[0], 0)
        self.assertEqual(self.spec(dict(self.base(), total=5))[0], 1)
        k1, k2 = t.address(101), t.address(202)
        self.assertEqual(self.spec(self.stake_world([(k1, 100), (k2, 90)]))[0], 0)
        self.assertEqual(self.spec(self.stake_world([(k1, 100), (k2, 40)]))[0], 1)

    def test_null_signer_root_and_precheck_words_still_modelled(self):
        self.assertEqual(self.spec(dict(self.base(), a_null=3, alen=40))[0], 0)
        self.assertEqual(self.spec(dict(self.base(), pre=0x100)), (0, (("pre", t.STAKES_AT, t.SIGNERS_AT),)))


class HelperDomains(unittest.TestCase):
    """Spec-only: geometry and memcmp helpers must refuse out-of-domain inputs, not crash or alias."""

    def test_geometry_helpers_refuse_out_of_domain(self):
        for bad in (-1, 0.5, True, "1", None):
            with self.assertRaises(ValueError):
                t.capacity(bad)
            with self.assertRaises(ValueError):
                t.minimum(bad)
        for bad in (-5, 0.5, True, "3", None):
            with self.assertRaises(ValueError):
                t.tree_height(bad)

    def test_memcmp_requires_equal_length_bytes(self):
        for left, right in ((b"ab", b"a"), (b"a", b"ab"), ([300], [0]), ("a", "b")):
            with self.assertRaises(ValueError):
                t.memcmp_result(left, right)

    def test_stream_and_address_seeds_are_exact(self):
        for bad in (-1, 1.5, True, "7"):
            with self.assertRaises(ValueError):
                t.Stream(bad)
            with self.assertRaises(ValueError):
                t.address(bad)
        for bad in (0, -3, 1.5, True):
            with self.assertRaises(ValueError):
                t.Stream(5).next(bad)

    def test_honest_helper_values_unchanged(self):
        self.assertEqual([t.capacity(h) for h in range(3)], [11, 143, 1727])
        self.assertEqual([t.minimum(h) for h in range(3)], [1, 3, 7])
        self.assertEqual([t.tree_height(c) for c in (0, 11, 12, 143, 144)], [0, 0, 1, 1, 2])
        self.assertEqual(t.memcmp_result(b"\x00", b"\xff"), 0xFFFFFF01)
        self.assertEqual(t.memcmp_result(b"same", b"same"), 0)
        self.assertEqual(len(t.address(101)), 20)
        self.assertEqual(t.Stream(5).next(11), t.Stream(5).next(11))
