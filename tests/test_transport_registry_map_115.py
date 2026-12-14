import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_registry_map_115 as tr  # noqa: E402


class Fixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = tr.load_image()
        tr.IMAGE_FOR_CONTROLS = cls.image

    def run_suite(self, check, count, seed, rig=None):
        rig = rig or tr.Rig(self.image)
        rng = tr.Rng(seed)
        failed = []
        for index in range(count):
            strings = tr.make_strings(rng, 24)
            ok, label = check(rig, rng, index, strings)
            if not ok:
                failed.append((index, label))
        return rig, failed


class ModelMatchesBytes(Fixture):
    def test_hasher_both_key_shapes(self):
        _, failed = self.run_suite(tr.check_hash, 400, 1)
        self.assertEqual(failed, [])

    def test_entry_probe_and_growth(self):
        _, failed = self.run_suite(tr.check_entry, 400, 2)
        self.assertEqual(failed, [])

    def test_reserve_rehash_resize_in_place_and_errors(self):
        rig, failed = self.run_suite(tr.check_reserve, 500, 3)
        self.assertEqual(failed, [])
        self.assertIn(0x4764749, rig.covered | rig.machine.seen)          # the swap with a DELETED slot is reached

    def test_record_sum_count_max_and_lock(self):
        rig, failed = self.run_suite(tr.check_record, 400, 4)
        self.assertEqual(failed, [])
        self.assertIn(0x4772158, rig.covered | rig.machine.seen)          # contended lock path is reached

    def test_each_function_range_decodes_to_its_fde_end(self):
        for name, lo, hi in tr.FUNCTIONS:
            self.assertTrue(0 <= hi - self.image.exact_fde(lo)[1] < 16, name)          # the rest is int3 padding
            self.assertTrue(tr.decode_range(self.image, lo, hi), name)


class ModelRules(unittest.TestCase):
    def test_sum_clamp_rules(self):
        inf = 0x7FF0000000000000
        self.assertEqual(tr.saturate_sum(0xBFF0000000000000, 7), 0)                # negative becomes +0
        self.assertEqual(tr.saturate_sum(0x8000000000000000, 7), 0x8000000000000000)   # -0.0 stays
        self.assertEqual(tr.saturate_sum(inf, 7), 7)                                # +inf becomes the constant
        self.assertEqual(tr.saturate_sum(inf | 1 << 63, 7), 0)
        self.assertEqual(tr.saturate_sum(inf + 1, 7), 0)                            # NaN becomes +0
        self.assertEqual(tr.saturate_sum(0x3FF0000000000000, 7), 0x3FF0000000000000)
        self.assertEqual(tr.saturate_sum(1, 7), 1)                                  # subnormals stay

    def test_capacity_rules(self):
        self.assertEqual([tr.capacity_to_buckets(cap) for cap in (1, 3, 4, 7, 8, 14, 15, 28)], [4, 4, 8, 8, 16, 16, 32, 32])
        self.assertEqual([tr.mask_to_capacity(mask) for mask in (3, 7, 15, 63)], [3, 7, 14, 56])

    def test_tag_is_compared_as_32_bits_and_shapes_differ(self):
        strings = {0x1000: b"abc"}
        self.assertTrue(tr.keys_equal((0x1000, 3, 5), (0x1000, 3, 5 | 1 << 40), strings))
        self.assertFalse(tr.keys_equal((0x1000, 3, 5), (0, 0x1000, 3), strings))
        self.assertNotEqual(tr.key_hash((0x1000, 3, 0), strings), tr.key_hash((0, 0x1000, 3), strings))

    def test_hash_depends_on_every_length_class(self):
        seen = set()
        for size in (0, 1, 3, 4, 7, 8, 16, 17, 32, 33, 49):
            seen.add(tr.key_hash((0, 0x2000, size), {0x2000: bytes(range(size))}))
        self.assertEqual(len(seen), 11)


class NegativeControls(Fixture):
    def test_wrong_digest_is_rejected(self):
        with self.assertRaises(tr.EvidenceError):
            tr.load_image(expected="0" * 64)

    def test_misaligned_function_end_is_rejected(self):
        with self.assertRaises(tr.EvidenceError):
            tr.decode_range(self.image, tr.HASHER, tr.HASHER_END - 1)

    def test_address_outside_functions_is_rejected(self):
        with self.assertRaises(tr.EvidenceError):
            self.image.exact_fde(tr.ENTRY + 1)

    def test_changed_rotate_amount_in_the_hasher_is_detected(self):
        rows = [row for row in tr.decode_range(self.image, tr.HASHER, tr.HASHER_END) if row.op == "rol"]
        at = rows[0].va + rows[0].imm_at
        patched = self.image.blob[self.image.offset(at)] ^ 1
        found = tr.first_divergence(self.image, {at: patched}, (("hash", tr.check_hash, 30),))
        self.assertIsNotNone(found)

    def test_flipped_overflow_branch_in_reserve_is_detected(self):
        row = [row for row in tr.decode_range(self.image, tr.RESERVE, tr.RESERVE_END) if row.va == 0x47642ED][0]
        self.assertEqual(row.op, "jcc")
        at = row.va + (0 if row.size == 2 else 1)
        found = tr.first_divergence(self.image, {at: self.image.blob[self.image.offset(at)] ^ 1}, (("reserve", tr.check_reserve, 200),))
        self.assertIsNotNone(found)

    def test_wrong_model_constant_is_detected(self):
        old = tr.HASH_K1
        tr.HASH_K1 = old ^ 1
        try:
            rig, failed = self.run_suite(tr.check_hash, 30, 1)
        finally:
            tr.HASH_K1 = old
        self.assertTrue(failed)

    def test_bent_expectations_are_rejected_by_the_comparison(self):
        results = tr.state_controls(self.image)
        self.assertEqual(len(results), 4)
        self.assertTrue(all(caught for _, _, caught in results))

    def test_input_controls_all_rejected(self):
        results = tr.input_controls(self.image)
        self.assertEqual(len(results), 5)
        self.assertTrue(all(caught for _, _, caught in results))


class Determinism(Fixture):
    def test_cases_are_reproducible(self):
        first = [(index, digest, steps) for index, _, _, digest, steps in tr.suite_cases(tr.Rig(self.image), tr.check_hash, 40, 5)]
        second = [(index, digest, steps) for index, _, _, digest, steps in tr.suite_cases(tr.Rig(self.image), tr.check_hash, 40, 5)]
        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()


class ExactRecordTests(unittest.TestCase):
    """Malformed records are refused before any mutation (no binary fixture needed)."""

    def refused(self, fn):
        with self.assertRaises(tr.EvidenceError):
            fn()

    def test_exact_hash_records_refused(self):
        strings = {0x1000: b'abcd', 0x2000: b'xy'}
        self.refused(lambda: tr.rol64(1, True))
        self.refused(lambda: tr.rol64(-1, 20))
        self.refused(lambda: tr.fold(-1, 2))
        self.refused(lambda: tr.hash_bytes_state([97, 98]))
        self.refused(lambda: tr.key_hash((0x1000, -1, 7), strings))
        self.refused(lambda: tr.key_hash((0x1000, 99, 0), strings))
        self.refused(lambda: tr.key_hash([0x1000, 2, 0], strings))
        self.refused(lambda: tr.key_hash((0x9999, 1, 0), strings))
        self.assertEqual(tr.key_hash((0x1000, 2, 5 | 1 << 40), strings),
                         tr.key_hash((0x1000, 2, 5), strings))

    def test_exact_capacity_and_float_records_refused(self):
        self.refused(lambda: tr.mask_to_capacity(2.5))
        self.refused(lambda: tr.mask_to_capacity(-1))
        self.refused(lambda: tr.mask_to_capacity(5))
        self.refused(lambda: tr.capacity_to_buckets(-5))
        self.refused(lambda: tr.capacity_to_buckets(True))
        self.refused(lambda: tr.saturate_sum(True, 0))
        self.refused(lambda: tr.to_bits(1))
        self.refused(lambda: tr.to_float(1 << 64))
        self.refused(lambda: tr.sse_arith('bogus', 0x3FF0000000000000, 0x4000000000000000))
        self.refused(lambda: tr.fdiv(1, 2))
        self.assertEqual(tr.saturate_sum(0x8000000000000000, 7), 0x8000000000000000)

    def test_exact_table_records_refused_before_mutation(self):
        strings = {0x1000: b'abcd'}
        m = tr.Model(strings)
        self.refused(lambda: m.reserve(-1, True))
        self.refused(lambda: m.reserve(1, 1))
        self.assertEqual((m.items, m.growth, m.events), (0, 0, []))
        m.reserve(4, True)
        h = tr.key_hash((0x1000, 2, 3), strings)
        m.insert_vacant(h, (0x1000, 2, 3))
        self.refused(lambda: m.insert_vacant(h, (0x1000, 2, 3)))
        self.assertEqual(m.items, 1)
        self.refused(lambda: m.insert_vacant(h ^ 1, (0x1000, 3, 3)))
        self.refused(lambda: m.set_ctrl(True, tr.EMPTY))
        self.refused(lambda: m.set_ctrl(0, 0x81))
        items = m.items
        self.refused(lambda: tr.record(m, (0x1000, 3, 3), 1.5, 0))
        self.assertEqual(m.items, items)
        tr.record(m, (0x1000, 3, 3), tr.to_bits(2.0), 0x7FF0000000000000)
        self.assertEqual(m.items, items + 1)

    def test_exact_full_table_probe_refused(self):
        strings = {0x1000: b'abcd'}
        m = tr.Model(strings)
        m.mask = 3
        m.ctrl = bytearray([1] * 20)
        m.items = 4
        self.refused(lambda: m.find((0x1000, 2, 3)))
        self.refused(lambda: m.find_insert_slot(0))

    def test_exact_tables_match_verdicts(self):
        strings = {0x1000: b'abcd'}
        a = tr.Model(strings)
        b = tr.Model(strings)
        a.mask = b.mask = 3
        a.ctrl = bytearray([0xFF] * 20)
        b.ctrl = bytearray([0xFF] * 20)
        a.growth = True
        b.growth = 1
        a.ctrl_at = b.ctrl_at = 0x5000
        self.assertFalse(tr.tables_match(a, b))
        a.growth = 1
        self.assertTrue(tr.tables_match(a, b))
        a.ctrl[3] ^= 1
        self.assertFalse(tr.tables_match(a, b))

    def test_exact_generator_and_comparison_records_refused(self):
        self.refused(lambda: tr.Rng(True))
        self.refused(lambda: tr.Rng(1).below(0))
        self.refused(lambda: tr.Rng(1).pick(()))
        self.refused(lambda: tr.Rng(1).chance(5, 3))
        self.refused(lambda: tr.compare_result('x', 1, 'd'))
        self.assertEqual(tr.compare_result('x', True, 'd'), (True, 'x:d'))
        self.refused(lambda: tr.build_table(tr.Rng(1), {0x1000: b'a'}, 3, 0, 0))
        self.refused(lambda: tr.record_update([0] * 6, 0, 0))


class ExactMachineTests(unittest.TestCase):
    """Interpreter records are refused exactly (stub image, no binary fixture)."""

    def test_exact_memory_and_machine_records_refused(self):
        img = _StubImage()
        mem = tr.Memory(img)
        mem.stack[0] = 7
        with self.assertRaises(tr.Halt):
            mem.reset(-1)
        self.assertEqual(mem.stack[0], 7)
        with self.assertRaises(tr.Halt):
            mem.write(tr.HEAP_BASE, 3, 1)
        with self.assertRaises(tr.Halt):
            mem.write(tr.HEAP_BASE, 8, -1)
        with self.assertRaises(tr.Halt):
            mem.put_bytes(tr.HEAP_BASE, [65])
        mc = tr.Machine(img)
        mc.regs[tr.RSP] = 0x1234
        with self.assertRaises(tr.Halt):
            mc.push(5)
        self.assertEqual(mc.regs[tr.RSP], 0x1234)
        with self.assertRaises(tr.Halt):
            mc.run(0x1000, {True: 5})
        with self.assertRaises(tr.Halt):
            mc.condition(16)
        with self.assertRaises(tr.Halt):
            tr.Machine(img, {True: 0x90})


class _StubImage(tr.Image):
    def __init__(self):
        self.blob = bytes(1024)
        self.relative_map = None
        self.sections = []
        self.mapped = []
        self.named = {}
        self.fde_ends = {}
        self.starts = []
