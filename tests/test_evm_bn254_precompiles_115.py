import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import evm_bn254_precompiles_115 as t  # noqa: E402

M64 = t.M64


def control_cases(per_target=60):
    out = []
    for target in t.TARGETS:
        s = t.Stream("test-" + target[0])
        out += [t.make_case(s, target) for _ in range(per_target)]
    return out


def hand(name, ln, limit, **kw):
    """One hand-built case for the named target."""
    target = t.ENTRIES[name]
    fam = target[2]
    c = {"target": name, "entry": target[1], "family": fam, "wrapper": target[3] is not None or target[4] is not None,
         "once": 0, "parity": 0, "alloc_fail": False, "ctx": 0x1234, "mode": "hand",
         "input": bytes((7 * i + 3) & 0xff for i in range(ln)), "limit": limit,
         "vt": ("ok", bytes(range(64))) if fam != "pair" else ("ok", 1), "cost": 0}
    if c["wrapper"]:
        if fam == "pair":
            c["w_per"], c["w_base"] = target[4], target[5]
        else:
            c["w_cost"] = target[3]
    else:
        if fam == "pair":
            c["per"], c["base"] = 34000, 45000
        else:
            c["cost"] = 150
    c.update(kw)
    return c


class Bn254Precompiles115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = t.Image(t.BINARY.read_bytes())
        cls.machine = t.TraceMachine(cls.image)
        cls.rows, cls.decoded, cls.consts = t.static_evidence(cls.image)
        cls.cases = control_cases()

    def run_one(self, c, mut=frozenset()):
        want = t.model(c, mut)
        got = t.run_case(self.machine, c)
        return want, got, t.compare(c, want, got, t.box_of(self.machine, c, want))

    def detected(self, mut=frozenset(), override=None):
        _, bad, _ = t.evaluate(self.image, self.cases, override=override, mut=mut, stop_on_first=True)
        return bad > 0

    # ----- input validation and static facts
    def test_wrong_digest_rejected(self):
        data = bytearray(t.BINARY.read_bytes())
        data[self.image.text["offset"] + 1] ^= 0x40
        with self.assertRaises(t.ToolError):
            t.Image(bytes(data))

    def test_code_outside_text_rejected(self):
        end = self.image.text["address"] + self.image.text["size"]
        with self.assertRaises(t.ToolError):
            self.image.code(end + 0x10, 4)
        with self.assertRaises(t.ToolError):
            self.image.code(end - 2, 4)

    def test_address_without_fde_rejected(self):
        with self.assertRaises(t.ToolError):
            t.ev.fde_rows(self.image, {t.ADD_RUN + 1})

    def test_function_extents(self):
        ends = {start: end for start, (_, end) in self.rows.items()}
        self.assertEqual(ends[0x5c15e20], 0x5c1607d)
        self.assertEqual(ends[0x5c16080], 0x5c162ad)
        self.assertEqual(ends[0x5c162b0], 0x5c165a6)
        for wrapper in (0x5c09750, 0x5c097f0, 0x5c15ba0, 0x5c15c40):
            self.assertEqual(ends[wrapper] - wrapper, 0x9a)
        for wrapper in (0x5c15ce0, 0x5c15d80):
            self.assertEqual(ends[wrapper] - wrapper, 0xa0)

    def test_got_slots_and_wrapper_constants(self):
        slots = self.consts["slots"]
        self.assertEqual(slots["add"]["word"], "0x5c15e20")
        self.assertEqual(slots["mul"]["word"], "0x5c16080")
        self.assertEqual(slots["pair"]["word"], "0x5c162b0")
        self.assertEqual(slots["memcpy-import"]["symbol"], "memcpy")
        imm = {k: {x[1] for x in v} for k, v in self.consts["immediates"].items()}
        self.assertIn("0x96", imm["0x5c09750"])
        self.assertIn("0x1f4", imm["0x5c097f0"])
        self.assertIn("0x1770", imm["0x5c15ba0"])
        self.assertIn("0x9c40", imm["0x5c15c40"])
        self.assertTrue({"0x84d0", "0xafc8"} <= imm["0x5c15ce0"])
        self.assertTrue({"0x13880", "0x186a0"} <= imm["0x5c15d80"])
        calls = {k: {x[1] for x in v} for k, v in self.consts["call_sites"].items()}
        self.assertIn("0x64eaec8", calls["0x5c09750"])
        self.assertIn("0x64eaec0", calls["0x5c15c40"])
        self.assertIn("0x64eaed0", calls["0x5c15d80"])

    def test_static_provider_is_not_initialised_in_the_file(self):
        self.assertEqual(len(bytes.fromhex(self.consts["static_initial_bytes"])), 0x18)

    # ----- reconstruction facts, each also checked against the machine code
    def test_pad_boundary_of_add_and_mul(self):
        for name, pad in (("add-run", 0x80), ("mul-run", 0x60)):
            for ln, label in ((pad - 1, "stack"), (pad, "in+0")):
                want, got, ok = self.run_one(hand(name, ln, 10_000))
                self.assertTrue(ok, (name, ln))
                vt = [e for e in want[1] if e[0].startswith("vt-")][0]
                self.assertEqual(vt[1], label)
                self.assertEqual(any(e[0] == "memcpy" for e in want[1]), label == "stack")

    def test_cost_above_limit_is_out_of_gas_before_any_provider_call(self):
        want, got, ok = self.run_one(hand("add-run", 128, 149))
        self.assertTrue(ok)
        self.assertEqual(want[1], [])
        self.assertEqual(int.from_bytes(want[0][8:16], "little"), t.OOG)
        want, got, ok = self.run_one(hand("add-run", 128, 150))
        self.assertTrue(ok)
        self.assertTrue(any(e[0] == "vt-add" for e in want[1]))

    def test_pair_check_order(self):
        # multiplication overflow wins over everything, then addition overflow, then gas, then length
        c = hand("pair-run", 384, 0, per=1 << 63, base=0)
        want, got, ok = self.run_one(c)
        self.assertTrue(ok)
        self.assertEqual(want[2], "mul-overflow")
        c = hand("pair-run", 192, 0, per=M64, base=1)
        want, got, ok = self.run_one(c)
        self.assertTrue(ok)
        self.assertEqual(want[2], "add-overflow")
        c = hand("pair-run", 193, 0, per=100, base=100)
        want, got, ok = self.run_one(c)
        self.assertTrue(ok)
        self.assertEqual(int.from_bytes(want[0][8:16], "little"), t.OOG)
        c = hand("pair-run", 193, 200, per=100, base=100)
        want, got, ok = self.run_one(c)
        self.assertTrue(ok)
        self.assertEqual(int.from_bytes(want[0][8:16], "little"), t.BAD_LEN)

    def test_pair_empty_input_uses_dangling_vector(self):
        want, got, ok = self.run_one(hand("pair-run", 0, 45000))
        self.assertTrue(ok)
        self.assertEqual([e for e in want[1] if e[0] == "vt-pair"][0][1:], (0, (), 8))
        self.assertFalse(any(e[0] in ("alloc", "dealloc") for e in want[1]))

    def test_pair_slice_descriptors(self):
        want, got, ok = self.run_one(hand("pair-run", 576, M64))
        self.assertTrue(ok)
        pairs = [e for e in want[1] if e[0] == "vt-pair"][0][2]
        self.assertEqual(pairs, ((0, 64, 64, 128), (192, 64, 256, 128), (384, 64, 448, 128)))
        self.assertIn(("dealloc", 96, 0), want[1])

    def test_low_bit_of_allocation_selects_bytes_vtable(self):
        for parity, word in ((0, t.V_EVEN), (1, t.V_ODD)):
            want, got, ok = self.run_one(hand("add-run", 128, M64, parity=parity))
            self.assertTrue(ok)
            self.assertEqual(int.from_bytes(want[0][0:8], "little"), word)

    def test_wrapper_widens_ok_and_error_results(self):
        want, got, ok = self.run_one(hand("mul-wrap-6000", 96, 6000))
        self.assertTrue(ok)
        self.assertEqual(int.from_bytes(want[0][0:8], "little"), t.OK_MARK)
        self.assertEqual(int.from_bytes(want[0][0x38:0x40], "little"), 6000)
        want, got, ok = self.run_one(hand("mul-wrap-6000", 96, 5999))
        self.assertTrue(ok)
        self.assertEqual(int.from_bytes(want[0][0:8], "little"), t.OOG)
        self.assertEqual(int.from_bytes(want[0][0x18:0x20], "little"), t.STATIC_B)
        self.assertEqual(int.from_bytes(want[0][0x50:0x58], "little"), 0x1234)
        want, got, ok = self.run_one(hand("add-wrap-150", 0, 149))
        self.assertTrue(ok)
        self.assertEqual(int.from_bytes(want[0][0x18:0x20], "little"), t.STATIC_A)

    def test_once_init_runs_before_provider_call(self):
        want, got, ok = self.run_one(hand("add-run", 10, M64, once=2))
        self.assertTrue(ok)
        kinds = [e[0] for e in want[1]]
        self.assertLess(kinds.index("once-init"), kinds.index("vt-add"))

    def test_alloc_failure_is_a_noreturn_boundary(self):
        want, got, ok = self.run_one(hand("mul-run", 96, M64, alloc_fail=True))
        self.assertTrue(ok)
        self.assertEqual(want[2], "alloc-error")

    def test_all_sampled_cases_match(self):
        total, bad, _ = t.evaluate(self.image, self.cases, machine=self.machine)
        self.assertEqual((total, bad), (len(self.cases), 0))

    # ----- negative controls
    def test_model_mutants_detected(self):
        for name in t.MODEL_MUTANTS:
            self.assertTrue(self.detected(mut=frozenset([name])), name)

    def test_code_mutants_detected(self):
        picked = [(va, byte, what) for va, byte, what in t.byte_candidates(self.decoded) if va not in t.EQUIVALENT][::7]
        self.assertGreaterEqual(len(picked), 15)
        for va, byte, what in picked:
            self.assertTrue(self.detected(override={va: byte}), what)

    def test_equivalent_mutants_are_really_unobservable(self):
        by_va = {va: byte for va, byte, _ in t.byte_candidates(self.decoded)}
        self.assertEqual(set(t.EQUIVALENT) - set(by_va), set())
        for va in t.EQUIVALENT:
            self.assertFalse(self.detected(override={va: by_va[va]}), hex(va))

    def test_corrupted_result_bytes_are_flagged(self):
        c = hand("add-wrap-500", 128, M64)
        want = t.model(c)
        got = t.run_case(self.machine, c)
        bad = bytearray(want[0])
        bad[0x38] ^= 1
        self.assertFalse(t.compare(c, (bytes(bad), want[1], want[2]), got, t.box_of(self.machine, c, want)))
        self.assertFalse(t.compare(c, (want[0], [e for e in want[1] if e[0] != "alloc"], want[2]), got, t.box_of(self.machine, c, want)))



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
        class Frozen(frozenset):
            pass
        self.assertEqual(t.stale(3), b'ZZZ')
        self.assertEqual(t.normalise_events([('noreturn', 'x'), ('a', 1)]), [('noreturn', 'x'), ('a', 1)])
        _c = {'wrapper': False, 'family': 'add'}
        _want = ((1).to_bytes(8, 'little') + b'\x00' * 8, [('vt-add',)], None)
        self.assertEqual(t.outcome(_c, _want), 'body/add/ok/in-place')
        self.assertEqual(t.result_text({'error': 'x'}), 'x')
        self.assertEqual(t.event_text({'error': 'x'}), '-')
        self.assertEqual(t.byte_candidates({}), [])
        for fn, args in ((t.stale, (True,)),
                         (t.stale, (Va(3),)),
                         (t.normalise_events, (Keys([('a', 1)]),)),
                         (t.outcome, (Map(_c), _want)),
                         (t.outcome, (_c, Got(_want))),
                         (t.result_text, (Map({'error': 'x'}),)),
                         (t.event_text, (Map({'error': 'x'}),)),
                         (t.byte_candidates, (Map({}),))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)


class SpecDomainsTest(unittest.TestCase):
    """Out-of-domain model state must refuse with ValueError instead of aliasing an honest case."""

    def mutated(self, c, **kw):
        c = dict(c)
        c.update(kw)
        return c

    def test_bad_cases_refused(self):
        add = hand("add-run", 128, M64)
        pair = hand("pair-run", 384, M64)
        awrap = hand("add-wrap-150", 128, M64)
        pwrap = hand("pair-wrap-34000", 384, M64)
        add_err = self.mutated(add, vt=("err", 1, bytes(24)))
        pair_err = self.mutated(pair, vt=("err", 5, 7, 11, 13))
        bad = [
            self.mutated(add, cost=True), self.mutated(add, cost=1.0), self.mutated(add, cost=-1),
            self.mutated(add, cost=1 << 64), self.mutated(add, cost="150"), self.mutated(add, cost=None),
            self.mutated(add, limit=-1), self.mutated(add, limit=1 << 64), self.mutated(add, limit=True),
            self.mutated(add, input=list(add["input"])), self.mutated(add, input=bytearray(add["input"])),
            self.mutated(add, input=None),
            self.mutated(add, once=1 << 32), self.mutated(add, once=-1), self.mutated(add, once=True),
            self.mutated(add, parity=2), self.mutated(add, parity=-1), self.mutated(add, parity=True),
            self.mutated(add, alloc_fail=1), self.mutated(add, alloc_fail="no"),
            self.mutated(add, ctx=1 << 64), self.mutated(add, ctx=-1), self.mutated(add, ctx=True),
            self.mutated(add, vt=("ok", bytes(63))), self.mutated(add, vt=("ok", bytes(65))),
            self.mutated(add, vt=["ok", bytes(64)]), self.mutated(add, vt=("bogus", bytes(64))),
            self.mutated(add, vt=("ok",)), self.mutated(add, vt=None),
            self.mutated(add_err, vt=("err", 256, bytes(24))), self.mutated(add_err, vt=("err", 1, bytes(23))),
            self.mutated(add_err, vt=("err", 1, bytes(25))), self.mutated(add_err, vt=("err", True, bytes(24))),
            self.mutated(pair, vt=("ok", 256)), self.mutated(pair, vt=("ok", -1)), self.mutated(pair, vt=("ok", True)),
            self.mutated(pair_err, vt=("err", 1 << 64, 7, 11, 13)), self.mutated(pair_err, vt=("err", 5, 256, 11, 13)),
            self.mutated(pair_err, vt=("err", 5, 7, -1, 13)), self.mutated(pair_err, vt=("err", 5, 7, 11)),
            self.mutated(pair, per=-1), self.mutated(pair, per=1 << 64), self.mutated(pair, per=True),
            self.mutated(pair, base=1.5), self.mutated(pair, cost=7),
            self.mutated(awrap, cost=7), self.mutated(pwrap, cost=7),
            self.mutated(awrap, w_cost=151), self.mutated(pwrap, w_per=34001), self.mutated(pwrap, w_base=0),
            self.mutated(add, target="mul-run"), self.mutated(add, entry=add["entry"] + 1),
            self.mutated(add, family="mul"), self.mutated(add, wrapper=True),
            self.mutated(add, mode="bogus"), self.mutated(add, mode=123),
            self.mutated(pair, cost_hint=12345), self.mutated(add, bogus=1),
        ]
        missing = dict(add)
        del missing["limit"]
        bad.append(missing)
        missing_pair = dict(pair)
        del missing_pair["per"]
        bad.append(missing_pair)
        for i, c in enumerate(bad):
            with self.subTest(case=i):
                with self.assertRaises(ValueError):
                    t.model(c)
        with self.assertRaises(ValueError):
            t.model(None)
        with self.assertRaises(ValueError):
            t.model(["not", "a", "dict"])

    def test_bad_mutants_and_entrypoints_refused(self):
        add = hand("add-run", 128, M64)
        awrap = hand("add-wrap-150", 128, M64)
        for mut in ("limit_ge", {"limit_ge"}, ["limit_ge"], frozenset({"bogus"}), None):
            with self.subTest(mut=repr(mut)):
                with self.assertRaises(ValueError):
                    t.model(add, mut)
        with self.assertRaises(ValueError):
            t.model_run(awrap)
        with self.assertRaises(ValueError):
            t.model_wrapper(add)
        with self.assertRaises(ValueError):
            t.model_run(add, under_wrapper="yes")

    def test_bad_helpers_refused(self):
        for call in (
            lambda: t.stale(-1), lambda: t.stale(-100),
            lambda: t.vt_result(t.Stream("x"), "bogus"), lambda: t.vt_result(t.Stream("x"), None),
            lambda: t.rand_bytes(t.Stream("x"), -1), lambda: t.rand_bytes(t.Stream("x"), True),
            lambda: t.make_case(t.Stream("x"), ("bogus", 1, "add", None, None, None)),
            lambda: t.make_case(t.Stream("x"), list(t.TARGETS[0])),
            lambda: t.arg_text(self.mutated(hand("add-run", 128, M64), cost=-1)),
            lambda: t.arg_text(None),
            lambda: t.outcome({"wrapper": False, "family": "add"}, ("short", [], None)),
            lambda: t.outcome({"wrapper": False, "family": "add"}, (bytes(16), "events", None)),
            lambda: t.outcome({"wrapper": 1, "family": "add"}, (bytes(16), [], None)),
        ):
            with self.assertRaises(ValueError):
                call()

    def test_byte_candidates_reject_non_exact_or_out_of_width_rows(self):
        class Va(int):
            pass
        class Row(tuple):
            pass
        class Insn(dict):
            pass
        good = {"op": 0x74, "bytes": b"\x74\x05"}
        self.assertEqual(t.byte_candidates({0x1000: [(0x1000, good)]}),
                         [(0x1000, 0x75, "0x1000 short condition flipped")])
        self.assertEqual(t.byte_candidates({0x1000: [(0x1000, {"op": 0xb8, "rex": 0x48,
                                                                "bytes": b"\x48\xb8" + bytes(8)})]}),
                         [(0x1002, 1, "0x1000 mov imm64 low byte 0x0 ^ 1")])
        # The decoder stores rex 0 when an instruction has no prefix.
        self.assertEqual(t.byte_candidates({0x1000: [(0x1000, {"op": 0xb8, "rex": 0,
                                                                "bytes": b"\xb8" + bytes(4)})]}),
                         [(0x1001, 1, "0x1000 mov imm32 low byte 0x0 ^ 1")])
        bad = [
            {True: [(0x1000, good)]}, {Va(0x1000): [(0x1000, good)]}, {1 << 64: [(0x1000, good)]},
            {0x1000: ((0x1000, good),)}, {0x1000: [Row((0x1000, good))]},
            {0x1000: [[0x1000, good]]}, {0x1000: [(True, good)]},
            {0x1000: [(Va(0x1000), good)]}, {0x1000: [(1 << 64, good)]},
            {0x1000: [(M64, good)]}, {0x1000: [(0x1000, Insn(good))]},
            {0x1000: [(0x1000, {"op": Va(0x74), "bytes": b"\x74\x05"})]},
            {0x1000: [(0x1000, {"op": 0x74, "bytes": bytearray(b"\x74\x05")})]},
            {0x1000: [(0x1000, {"op": 0x83, "imm": 1, "bytes": [0x83, 0xc0, 0x105]})]},
            {0x1000: [(0x1000, {"op": 0x74, "bytes": b"\x74"})]},
            {0x1000: [(0x1000, {"op": 0x0f84, "bytes": b"\x84\x90" + bytes(4)})]},
            {0x1000: [(0x1000, {"op": 0x83, "imm": True, "bytes": b"\x83\xc0\x01"})]},
            {0x1000: [(0x1000, {"op": 0xb8, "bytes": b"\xb8" + bytes(4)})]},
            {0x1000: [(0x1000, {"op": 0xb8, "rex": 0x108, "bytes": b"\x48\xb8" + bytes(8)})]},
            {0x1000: [(0x1000, {"op": 0xb8, "rex": True, "bytes": b"\xb8" + bytes(4)})]},
            {0x1000: [(0x1000, {"op": 0xb8, "rex": 0x48, "bytes": b"\x48\xb8" + bytes(7)})]},
            {0x1000: [(0x1000, {"op": 0xb8, "rex": 0x40, "bytes": b"\x40\xb8" + bytes(3)})]},
            {0x1000: [(0x1000, {"op": 0xb8, "rex": 0, "bytes": b"\xb8" + bytes(3)})]},
            {0x1000: [(0x1000, {"op": 0x81, "bytes": b"\x81\xc0" + bytes(3)})]},
            {0x1000: [(0x1000, {"op": 0xc7, "bytes": b"\xc7\xc0" + bytes(3)})]},
        ]
        for decoded in bad:
            with self.subTest(decoded=repr(decoded)):
                with self.assertRaises(ValueError):
                    t.byte_candidates(decoded)

    def test_honest_cases_still_model(self):
        for target in t.TARGETS:
            s = t.Stream("spec-" + target[0])
            for _ in range(40):
                c = t.make_case(s, target)
                out, events, panic = t.model(c)
                self.assertEqual(len(out), 0x58 if c["wrapper"] else 0x28)
                self.assertTrue(t.arg_text(c))
        for name, ln, lim, kw in (("add-run", 127, 10000, {}), ("pair-run", 384, 0, {"per": 1 << 63, "base": 0}),
                                  ("pair-run", 0, 45000, {}), ("mul-wrap-6000", 96, 6000, {}),
                                  ("add-run", 10, M64, {"once": 2}), ("mul-run", 96, M64, {"alloc_fail": True})):
            c = hand(name, ln, lim, **kw)
            out, events, panic = t.model(c)
            self.assertEqual(len(out), 0x58 if c["wrapper"] else 0x28)
        self.assertEqual(t.stale(3), b"ZZZ")
        self.assertEqual(t.stale(0), b"")


def _pinned_constants_refused_1015():
    # PAD/SLICE2 rebound changed input padding and slice lengths,
    # OOG/BAD_LEN/OK_MARK rebound spelled substituted status words,
    # VT_SLOT/bool/static/vtable words rebound changed dispatch and
    # result frames, fills/ALLOC_BASE/M64 rebound changed frame bytes,
    # the boxed pointer and the overflow width; any name deleted crashed
    # raw. The names could be rebound or deleted unchecked.
    import evm_bn254_precompiles_115 as mod
    names = ('M64', 'OOG', 'BAD_LEN', 'OK_MARK', 'PAD', 'SLICE2',
             'VT_SLOT', 'BOOL_TRUE', 'BOOL_FALSE', 'STATIC_A', 'STATIC_B',
             'V_ODD', 'V_EVEN', 'STACK_FILL', 'OUT_FILL', 'ALLOC_BASE')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.stale(3)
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
        mod.PAD = {}
        try:
            refused()
        finally:
            mod.PAD = saved['PAD']
        del mod.PAD
        try:
            refused()
        finally:
            mod.PAD = saved['PAD']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.stale(3) == bytes([0x5a]) * 3
    _case = {'target': 'add-run', 'entry': 0x5c15e20,
             'family': 'add', 'wrapper': False, 'once': 0,
             'parity': 0, 'alloc_fail': False, 'ctx': 0,
             'vt': ('ok', bytes(64)), 'mode': 'hand',
             'input': b'', 'limit': 0, 'cost': 150}
    _out, _events, _panic = mod.model(_case)
    assert _panic is None and _events == []
    assert int.from_bytes(_out[8:16], 'little') == mod.OOG
    assert mod.BAD_LEN == 0x800000000000000a
    assert mod.PAD == {'add': 0x80, 'mul': 0x60}
    assert mod.VT_SLOT == {'add': 0x30, 'mul': 0x38, 'pair': 0x40}


class PinnedConstantsRefused1015(unittest.TestCase):
    def test_pinned_constants_refused_1015(self):
        _pinned_constants_refused_1015()

if __name__ == "__main__":
    unittest.main()
