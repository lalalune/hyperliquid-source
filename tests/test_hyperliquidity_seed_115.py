import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import hyperliquidity_seed_115 as h  # noqa: E402

DATA = h.TARGET.read_bytes()
IMAGE = h.cpu.Image(DATA)
h.init(IMAGE)


class Digest(unittest.TestCase):
    def test_digest_matches(self):
        self.assertTrue(h.check_digest(DATA))

    def test_flipped_byte_is_refused(self):
        damaged = bytearray(DATA)
        damaged[1234] ^= 0x40
        self.assertFalse(h.check_digest(bytes(damaged)))

    def test_body_extent(self):
        self.assertEqual(h.body_extent(IMAGE, h.ENTRY), h.SIZE)
        with self.assertRaises(h.cpu.ToolError):
            h.body_extent(IMAGE, h.ENTRY + 1)


class Messages(unittest.TestCase):
    def test_texts(self):
        self.assertEqual(h.MESSAGES["too_many"], b"too many Hyperliquidity orders")
        self.assertEqual(h.MESSAGES["quote"], b"quote token must be USDC for Hyperliquidity")
        self.assertEqual(h.MESSAGES["funds"], b"insufficient usdc for seeding hyperliquidity")
        self.assertTrue(h.MESSAGES["mcap"].startswith(b"market cap must be in range [1B, 100B] USDC"))
        self.assertEqual(len(h.MESSAGES["mcap"]), 119)

    def test_unknown_text_does_not_classify(self):
        self.assertEqual(h.classify(("err", b"other")), "err:?")


class Specification(unittest.TestCase):
    def test_saturation_edges(self):
        c = h.CONV
        self.assertEqual(h.saturate(float("nan"), c), 0)
        self.assertEqual(h.saturate(float("inf"), c), 0)
        self.assertEqual(h.saturate(-1.5, c), 0)
        self.assertEqual(h.saturate(-0.0, c), 0)
        self.assertEqual(h.saturate(12345.9, c), 12345)
        self.assertEqual(h.saturate(2.0 ** 63, c), 1 << 63)
        self.assertEqual(h.saturate(2.0 ** 64, c), h.U64)
        self.assertEqual(h.saturate(1e300, c), h.U64)

    def test_tree_search(self):
        self.assertIsNone(h.tree_search(0, [], None, 5))
        self.assertIsNotNone(h.tree_search(0, [1, 5, 9], None, 5))
        kids = [([1, 2], None), ([6, 7], None)]
        self.assertIsNotNone(h.tree_search(1, [5], kids, 7))
        self.assertIsNone(h.tree_search(1, [5], kids, 3))

    def test_cases_are_deterministic(self):
        self.assertEqual(h.make_case(77), h.make_case(77))
        self.assertNotEqual(h.make_case(77), h.make_case(78))


class Bytes(unittest.TestCase):
    def test_sample_matches_specification(self):
        self.assertIsNone(h.run_cases(IMAGE, 600))

    def test_outcome_classes_are_reached(self):
        seen = set()
        for i in range(len(h.CLASSES) * 4):
            seen.add(h.classify(h.compare(IMAGE, h.make_case(i))[1]))
        for want in ("ok", "err:exists", "err:hold", "err:quote", "err:no_supply", "err:config", "err:balance",
                     "err:start_value", "err:mcap", "err:funds", "panic:panic_rows"):
            self.assertIn(want, seen)

    def test_hype_is_exempt_from_the_market_cap_band(self):
        hit = 0
        for i in range(h.CLASSES.index("hype"), 40 * len(h.CLASSES), len(h.CLASSES)):
            got = h.compare(IMAGE, h.make_case(i))[1]
            hit += got[0] == "ok" or got[0] == "err" and got[1] != h.MESSAGES["mcap"]
        self.assertGreater(hit, 0)


class NegativeControls(unittest.TestCase):
    def test_wrong_specifications_are_caught(self):
        for name in ("many_gt", "hold_inv", "cost_ge", "hype_any", "order_swap", "supply_skip"):
            self.assertIsNotNone(h.run_cases(IMAGE, 700, (name,)), name)

    def test_damaged_bytes_are_caught(self):
        for patch in h.BYTE_PATCHES[:12:3]:
            self.assertIsNotNone(h.run_cases(h.patched_image(IMAGE, patch), 700), patch[0])

    def test_missing_pattern_is_refused(self):
        with self.assertRaises(h.cpu.ToolError):
            h.patched_image(IMAGE, ("none", b"\x00\x01\x02\x03\x04\x05\x06\x07\x08", 0, 1, "absent"))

    def test_misc_controls_all_detected(self):
        for name, meaning, detected in h.misc_controls(IMAGE):
            self.assertTrue(detected, name)

    def test_unknown_call_site_is_refused(self):
        m = h.Recorder(IMAGE)
        m.setup({})
        with self.assertRaises(h.cpu.ToolError):
            m.call(0, h.ENTRY + 2)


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
        self.assertEqual(h.tree_search(0, [1, 5, 9], None, 5), ([1, 5, 9], 1))
        self.assertEqual(h.find_value(0, [1, 5], [10, 50], None, 5), 50)
        self.assertTrue(h.band_ok(1, 1, 0xaae60 * 100))
        self.assertEqual(h.split_children([1, 2, 3, 4], [1]), [[1], [3, 4]])
        self.assertEqual(h.classify(('ok', 1)), 'ok')
        self.assertFalse(h.check_digest(b'x'))
        for fn, args in ((h.tree_search, (True, [1, 5, 9], None, 5)),
                         (h.tree_search, (0, Keys([1, 5, 9]), None, 5)),
                         (h.tree_search, (0, [1, 5, 9], None, Va(5))),
                         (h.band_ok, (True, 1, 0xaae60 * 100)),
                         (h.band_ok, (1, 1, Va(0xaae60 * 100))),
                         (h.band_ok, (1, 1, 0xaae60 * 100, [])),
                         (h.find_value, (0, Keys([1, 5]), [10, 50], None, 5)),
                         (h.find_value, (0, [1, 5], Keys([10, 50]), None, 5)),
                         (h.find_value, (Va(0), [1, 5], [10, 50], None, 5)),
                         (h.split_children, (Keys([1, 2, 3, 4]), [1])),
                         (h.split_children, ([1, 2, 3, 4], Keys([1]))),
                         (h.classify, (Got(('ok', 1)),)),
                         (h.check_digest, (bytearray(b'x'),))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)


class ExactConvertInputs(unittest.TestCase):
    CONSTS = (10.0, 2.0 ** 63, 8.0)

    def test_int_bool_and_shape_spellings_refused(self):
        # trunc_signed(1)/trunc_signed(True) let an int/bool spell the
        # double, and saturate read an int value, list constants or
        # int constants as its f64 conversion operands.
        for call in (lambda: h.trunc_signed(1),
                     lambda: h.trunc_signed(True),
                     lambda: h.saturate(1, self.CONSTS),
                     lambda: h.saturate(True, self.CONSTS),
                     lambda: h.saturate(1.0, list(self.CONSTS)),
                     lambda: h.saturate(1.0, (10, 2.0 ** 63, 8.0))):
            with self.assertRaises(ValueError):
                call()

    def test_exact_convert_inputs_unchanged(self):
        self.assertEqual(h.trunc_signed(1.9), 1)
        self.assertEqual(h.trunc_signed(-1.9), (-1) & h.U64)
        self.assertEqual(h.trunc_signed(float("nan")), 1 << 63)
        self.assertEqual(h.trunc_signed(2.0 ** 63), 1 << 63)
        self.assertEqual(h.saturate(5.0, self.CONSTS), 5)
        self.assertEqual(h.saturate(-1.0, self.CONSTS), 0)
        self.assertEqual(h.saturate(25.0, self.CONSTS), h.U64)


class DeletedFieldControls(unittest.TestCase):
    def test_deleted_fields_refuse_before_mutating(self):
        # del recorder.case crashed call() with AttributeError
        # only after targets had already recorded the site.
        recorder = h.Recorder(IMAGE)
        recorder.setup({})
        del recorder.case
        with self.assertRaises(ValueError):
            recorder.call(0, h.ENTRY + 0x118)
        self.assertEqual(recorder.targets, {})
        recorder = h.Recorder(IMAGE)
        recorder.setup({})
        del recorder.mem
        with self.assertRaises(ValueError):
            recorder.wr(0x1000, b"ab")
        recorder = h.Recorder(IMAGE)
        recorder.setup({})
        recorder.wr(0x1000, b"ab")
        self.assertEqual(recorder.rd(0x1000, 2), b"ab")



def _pinned_constants_refused_1145():
    # MAX_LEVELS/MIN_LEVELS rebound moved the seeding level limits,
    # BANDS/PRICE_MAX/Y_MAX/START_MIN/LIM rebound checked other bands
    # and caps, MSG/MSG_LEN rebound spelled truncated refusals,
    # ENTRY/SIZE/SITES/BYTE_PATCHES rebound attested other bodies and
    # controls, SHA rebound moved the identity gate in check_digest; any
    # name deleted crashed raw or passed unchecked.
    import hyperliquidity_seed_115 as mod
    names = ('SHA', 'ENTRY', 'SIZE', 'CAP_CHECK', 'CAP_SIZE', 'WINDOW',
             'MIN', 'OK_TAG', 'ERR_TAG', 'LIM', 'MAX_LEVELS', 'MIN_LEVELS',
             'PRICE_MAX', 'Y_MAX', 'START_MIN', 'BANDS', 'ROWS', 'TOKS',
             'NAMES', 'SUP', 'MNODES', 'RNODES', 'RRING', 'ROBJ', 'LEVELS',
             'OUT', 'DEFAULT_R', 'ONCE_CTX', 'ONCE_DFLT', 'CTX_INIT',
             'TOKEN_STRIDE', 'ROW_STRIDE', 'SITES', 'MSG', 'MSG_LEN',
             'CLASSES', 'BYTE_PATCHES', 'SPEC_MUTANTS', 'CASES',
             'CONTROL_CASES')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.band_ok(1, 1, 70000000)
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
        mod.MSG = {}
        try:
            refused()
        finally:
            mod.MSG = saved['MSG']
        del mod.MAX_LEVELS
        try:
            refused()
        finally:
            mod.MAX_LEVELS = saved['MAX_LEVELS']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.band_ok(1, 1, 70000000) is True
    assert mod.band_ok(1, 1, 69999999) is False
    assert mod.band_ok(1, 1, 130000000) is True
    assert mod.band_ok(1, 1, 130000001) is False
    assert mod.classify(('ok',)) == 'ok'
    assert mod.classify(('panic', 'x')) == 'panic:x'
    assert mod.check_digest(b'') is False
    assert mod.trunc_signed(1.5) == 1
    assert mod.trunc_signed(-1.5) == mod.U64
    assert mod.MAX_LEVELS == 4000 and mod.MIN_LEVELS == 10
    assert mod.BANDS[0] == (1000000000, 100000000000)
    assert mod.MSG_LEN['too_many'] == 30
    assert mod.ENTRY == 59490304


class PinnedConstantsRefused1145(unittest.TestCase):
    def test_pinned_constants_refused_1145(self):
        _pinned_constants_refused_1145()

if __name__ == "__main__":
    unittest.main()
