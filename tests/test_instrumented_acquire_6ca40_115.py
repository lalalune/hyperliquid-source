import importlib.util
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "instrumented_acquire_6ca40_115",
    Path(__file__).resolve().parents[1]
    / "tools/instrumented_acquire_6ca40_115.py",
)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def make_hooks(tls_byte=0, global_nonzero=False, timer_values=()):
    calls = []
    timer = iter(timer_values)
    hooks = {
        "tls_byte": tls_byte,
        "global_nonzero": global_nonzero,
        "counter": [0],
        "prologue": lambda: calls.append("prologue"),
        "tls_getter": lambda: calls.append("tls_getter"),
        "begin": lambda record: calls.append(("begin", dict(record))),
        "now": lambda: next(timer),
        "lock": lambda: calls.append("lock"),
        "observe": lambda ctx, typ, elapsed: calls.append(
            ("observe", typ, elapsed)
        ),
    }
    return hooks, calls


def obj(ctx_byte=None, flag=True, typ=0x34):
    ctx = None if ctx_byte is None else {"byte": ctx_byte}
    return {"ctx": ctx, "flag_nonzero": flag, "type_code": typ}


class InstrumentedAcquireTests(unittest.TestCase):
    def test_fast_timer_path_full_order(self):
        hooks, calls = make_hooks(
            tls_byte=5, global_nonzero=True, timer_values=(100, 160)
        )
        out = mod.acquire(obj(ctx_byte=5), hooks)
        self.assertEqual(
            [c for c in calls if isinstance(c, str)],
            ["prologue", "tls_getter", "lock"],
        )
        # begin carries the record; now runs twice around the lock.
        self.assertEqual(calls[2][0], "begin")
        self.assertEqual(calls[2][1]["flag"], True)
        self.assertEqual(calls[2][1]["type_code"], 0x34)
        self.assertEqual(out["events"], [
            "prologue", "tls_getter", "begin", "now", "lock", "now",
            "observe",
        ])
        self.assertEqual(calls[-1], ("observe", 0x34, 60))
        self.assertEqual(out["counter"], 60)
        self.assertTrue(out["guard_dispose_on_unwind"])

    def test_fast_non_timer_type_locks_only_after_begin(self):
        hooks, calls = make_hooks(tls_byte=5, timer_values=())
        out = mod.acquire(obj(ctx_byte=9, typ=0x33), hooks)
        self.assertEqual(out["events"], ["prologue", "begin", "lock"])
        self.assertEqual(out["counter"], 0)
        self.assertFalse(out["guard_dispose_on_unwind"])

    def test_fast_zero_first_timer_skips_rest(self):
        hooks, calls = make_hooks(tls_byte=5, timer_values=(0,))
        out = mod.acquire(obj(ctx_byte=9), hooks)
        self.assertEqual(out["events"], ["prologue", "begin", "now", "lock"])
        self.assertEqual(out["counter"], 0)
        self.assertFalse(out["guard_dispose_on_unwind"])

    def test_fallback_timer_path_no_observe(self):
        hooks, calls = make_hooks(tls_byte=6, timer_values=(10, 25))
        out = mod.acquire(obj(ctx_byte=None, flag=False), hooks)
        self.assertEqual(out["events"], [
            "prologue", "begin", "now", "lock", "now",
        ])
        self.assertEqual(out["counter"], 15)
        self.assertTrue(out["guard_dispose_on_unwind"])

    def test_fallback_no_tls_flag_locks_directly(self):
        hooks, calls = make_hooks(tls_byte=4, timer_values=())
        out = mod.acquire(obj(ctx_byte=None, flag=False), hooks)
        self.assertEqual(out["events"], ["prologue", "lock"])
        self.assertEqual(out["counter"], 0)

    def test_context_byte_at_limit_falls_back(self):
        hooks, calls = make_hooks(tls_byte=5, timer_values=(7, 9))
        out = mod.acquire(obj(ctx_byte=4), hooks)
        # Byte == 4 is not > 4, so the fallback runs: no observe.
        self.assertNotIn("observe", out["events"])
        self.assertEqual(out["counter"], 2)

    def test_context_byte_above_limit_is_fast(self):
        hooks, calls = make_hooks(tls_byte=0, timer_values=(3, 8))
        out = mod.acquire(obj(ctx_byte=5), hooks)
        # Fast path even with the TLS flag clear: observe still runs,
        # the counter add does not.
        self.assertIn("observe", out["events"])
        self.assertEqual(out["counter"], 0)

    def test_tls_byte_at_limit_no_timer_in_fallback(self):
        hooks, calls = make_hooks(tls_byte=4, timer_values=())
        out = mod.acquire(obj(ctx_byte=2), hooks)
        self.assertEqual(out["events"], ["prologue", "lock"])

    def test_global_zero_skips_tls_getter(self):
        hooks, calls = make_hooks(tls_byte=5, timer_values=(1, 2))
        out = mod.acquire(obj(ctx_byte=9), hooks)
        self.assertNotIn("tls_getter", out["events"])

    def test_tls_byte_read_at_byte_width(self):
        # The TLS field is one byte: 0x100 reads as 0, which is not
        # above the limit, so the fallback locks directly.
        hooks, calls = make_hooks(tls_byte=0x100, timer_values=())
        out = mod.acquire(obj(ctx_byte=None, flag=False), hooks)
        self.assertEqual(out["events"], ["prologue", "lock"])
        self.assertFalse(out["record_flag"])

    def test_context_byte_read_at_byte_width(self):
        # The context field is one byte: 0x100 reads as 0, so the
        # gate is not fast and, with the TLS byte clear, no begin.
        hooks, calls = make_hooks(tls_byte=0, timer_values=(3, 8))
        out = mod.acquire(obj(ctx_byte=0x100), hooks)
        self.assertEqual(out["events"], ["prologue", "lock"])
        self.assertEqual(out["counter"], 0)

    def test_type_code_read_at_dword_width(self):
        # The type code lives in r15d: 0x34 + 2**32 reads as 0x34,
        # so the virtual-timer path runs and the record/observe
        # carry the dword value.
        hooks, calls = make_hooks(tls_byte=5, timer_values=(10, 25))
        out = mod.acquire(obj(ctx_byte=5, typ=0x34 + 2 ** 32), hooks)
        self.assertEqual(out["events"], [
            "prologue", "begin", "now", "lock", "now", "observe",
        ])
        self.assertEqual(calls[1][1]["type_code"], 0x34)
        self.assertEqual(calls[-1], ("observe", 0x34, 15))
        self.assertEqual(out["counter"], 15)

    def test_null_object_raises(self):
        hooks, _ = make_hooks()
        with self.assertRaises(mod.NullObjectError):
            mod.acquire(None, hooks)

    def test_null_context_with_flag_falls_back(self):
        hooks, calls = make_hooks(tls_byte=4, timer_values=())
        out = mod.acquire(obj(ctx_byte=None, flag=True), hooks)
        self.assertEqual(out["events"], ["prologue", "lock"])



class NullContextQwordTests(unittest.TestCase):
    def test_zero_context_qword_is_null(self):
        # 0x606ca76 test %r12,%r12: a zero ctx qword is ungated and
        # falls back exactly like None (no observe call).
        for null in (None, 0, 1 << 64):
            hooks, _ = make_hooks(tls_byte=5, timer_values=(10, 25))
            out = mod.acquire({"ctx": null, "flag_nonzero": True,
                               "type_code": 0x34}, hooks)
            self.assertEqual(out["events"], [
                "prologue", "begin", "now", "lock", "now"])
            self.assertEqual(out["counter"], 15)

    def test_non_null_or_bool_context_still_refused(self):
        for bad in (False, True, 0.0, 1, (1 << 64) + 1):
            hooks, calls = make_hooks(tls_byte=5, timer_values=(10, 25))
            with self.assertRaises(ValueError):
                mod.acquire({"ctx": bad, "flag_nonzero": True,
                             "type_code": 0x34}, hooks)
            self.assertNotIn("lock", calls)


class NativeWidthExactnessTests(unittest.TestCase):
    def test_bool_byte_dword_fields_refused_before_begin_lock(self):
        for kwargs, o in ((dict(tls_byte=True), obj(ctx_byte=5)),
                          (dict(tls_byte=5), obj(ctx_byte=True)),
                          (dict(tls_byte=5), obj(ctx_byte=5, typ=True)),
                          (dict(tls_byte=5.0), obj(ctx_byte=5))):
            hooks, calls = make_hooks(**kwargs)
            with self.assertRaises(ValueError):
                mod.acquire(o, hooks)
            # Prologue already ran (binary order); begin/lock did not.
            self.assertEqual(calls, ["prologue"])

    def test_context_byte_unread_when_ungated(self):
        hooks, calls = make_hooks(tls_byte=0)
        out = mod.acquire(obj(ctx_byte=True, flag=False), hooks)
        self.assertEqual(out["events"], ["prologue", "lock"])

    def test_wide_byte_and_dword_wrap(self):
        hooks, calls = make_hooks(tls_byte=0x105, timer_values=(10, 25))
        out = mod.acquire(obj(ctx_byte=0x105, typ=0x34 + (1 << 32)),
                          hooks)
        self.assertIn("observe", out["events"])
        self.assertEqual(out["counter"], 15)

class CounterMemoryAddTests(unittest.TestCase):
    def test_counter_add_keeps_updates_made_by_callees(self):
        # 0x606cc50 add %rbx,0x1b8(%rax) reads the TLS qword after
        # the lock call, so a lock that adds 100 is not overwritten.
        hooks, _ = make_hooks(tls_byte=5, timer_values=(10, 25))

        def lock():
            hooks["counter"][0] += 100

        hooks["lock"] = lock
        out = mod.acquire(obj(ctx_byte=9), hooks)
        self.assertEqual(hooks["counter"], [115])
        self.assertEqual(out["counter"], 115)

    def test_counter_without_add_reports_live_value(self):
        hooks, _ = make_hooks(tls_byte=0)

        def lock():
            hooks["counter"][0] += 100

        hooks["lock"] = lock
        out = mod.acquire(obj(ctx_byte=None, flag=False), hooks)
        self.assertEqual(out["counter"], 100)

    def test_counter_add_still_wraps(self):
        hooks, _ = make_hooks(tls_byte=5, timer_values=(10, 25))
        hooks["counter"][0] = (1 << 64) - 5
        out = mod.acquire(obj(ctx_byte=9), hooks)
        self.assertEqual((out["counter"], hooks["counter"]), (10, [10]))


class ExactShapeTests(unittest.TestCase):
    def test_non_callable_hook_refused_not_silently_skipped(self):
        hooks, calls = make_hooks(tls_byte=0)
        hooks["lock"] = 42
        with self.assertRaises(ValueError):
            mod.acquire(obj(ctx_byte=None, flag=False), hooks)
        self.assertEqual(calls, ["prologue"])

    def test_truthy_gate_spellings_refused(self):
        for mutate in (
                lambda h, o: o.update(flag_nonzero=1),
                lambda h, o: h.update(global_nonzero="yes")):
            hooks, calls = make_hooks(tls_byte=0)
            o = obj(ctx_byte=9)
            mutate(hooks, o)
            with self.assertRaises(ValueError):
                mod.acquire(o, hooks)
            self.assertNotIn("lock", calls)

    def test_counter_shape_and_value_exact(self):
        for bad in ([True], [1.5], (0,), [0, 0], None):
            hooks, calls = make_hooks(tls_byte=5, timer_values=(1, 2))
            hooks["counter"] = bad
            with self.assertRaises(ValueError):
                mod.acquire(obj(ctx_byte=9), hooks)
            self.assertEqual(calls, ["prologue"])

    def test_dict_subclasses_refused(self):
        class Lying(dict):
            def get(self, name, default=None):
                return default

        hooks, calls = make_hooks()
        with self.assertRaises(ValueError):
            mod.acquire(Lying(obj(ctx_byte=9)), hooks)
        hooks, calls = make_hooks()
        with self.assertRaises(ValueError):
            mod.acquire(obj(ctx_byte=9), Lying(hooks))
        hooks, calls = make_hooks(tls_byte=5, timer_values=(1, 2))
        o = obj(ctx_byte=9)
        o["ctx"] = Lying(byte=9)
        with self.assertRaises(ValueError):
            mod.acquire(o, hooks)
        self.assertNotIn("lock", calls)

    def test_str_subclass_field_keys_are_not_the_record(self):
        class S(str):
            pass

        # obj spelled only through str-subclass keys: flag_nonzero
        # is absent, so the exact-bool gate refuses before lock.
        hooks, calls = make_hooks(tls_byte=5, timer_values=(1, 2))
        o = {S(k): v for k, v in obj(ctx_byte=9).items()}
        with self.assertRaises(ValueError):
            mod.acquire(o, hooks)
        self.assertEqual(calls, ["prologue"])
        # hooks spelled only through str-subclass keys: no hook
        # runs and the counter is absent, so it refuses.
        hooks, calls = make_hooks(tls_byte=5, timer_values=(1, 2))
        hooks = {S(k): v for k, v in hooks.items()}
        with self.assertRaises(ValueError):
            mod.acquire(obj(ctx_byte=9), hooks)
        self.assertEqual(calls, [])
        # ctx byte under a str-subclass key is a missing field,
        # refused with ValueError instead of spelling the gate.
        hooks, calls = make_hooks(tls_byte=5, timer_values=(1, 2))
        o = obj(ctx_byte=9)
        o["ctx"] = {S("byte"): 9}
        with self.assertRaises(ValueError):
            mod.acquire(o, hooks)
        self.assertNotIn("lock", calls)
        # Exact keys still run the full fast path.
        hooks, calls = make_hooks(tls_byte=5, timer_values=(1, 2))
        out = mod.acquire(obj(ctx_byte=9), hooks)
        self.assertIn("observe", out["events"])

class ExactShapeTests_pr13566(unittest.TestCase):
    def test_non_callable_hook_refused_not_silently_skipped(self):
        hooks, calls = make_hooks(tls_byte=0)
        hooks["lock"] = 42
        with self.assertRaises(ValueError):
            mod.acquire(obj(ctx_byte=None, flag=False), hooks)
        self.assertEqual(calls, ["prologue"])

    def test_truthy_gate_spellings_refused(self):
        for mutate in (
                lambda h, o: o.update(flag_nonzero=1),
                lambda h, o: h.update(global_nonzero="yes")):
            hooks, calls = make_hooks(tls_byte=0)
            o = obj(ctx_byte=9)
            mutate(hooks, o)
            with self.assertRaises(ValueError):
                mod.acquire(o, hooks)
            self.assertNotIn("lock", calls)

    def test_counter_shape_and_value_exact(self):
        for bad in ([True], [1.5], (0,), [0, 0], None):
            hooks, calls = make_hooks(tls_byte=5, timer_values=(1, 2))
            hooks["counter"] = bad
            with self.assertRaises(ValueError):
                mod.acquire(obj(ctx_byte=9), hooks)
            self.assertEqual(calls, ["prologue"])

    def test_dict_subclasses_refused(self):
        class Lying(dict):
            def get(self, name, default=None):
                return default

        hooks, calls = make_hooks()
        with self.assertRaises(ValueError):
            mod.acquire(Lying(obj(ctx_byte=9)), hooks)
        hooks, calls = make_hooks()
        with self.assertRaises(ValueError):
            mod.acquire(obj(ctx_byte=9), Lying(hooks))
        hooks, calls = make_hooks(tls_byte=5, timer_values=(1, 2))
        o = obj(ctx_byte=9)
        o["ctx"] = Lying(byte=9)
        with self.assertRaises(ValueError):
            mod.acquire(o, hooks)
        self.assertNotIn("lock", calls)

    def test_undocumented_extra_keys_refuse(self):
        hooks, calls = make_hooks()
        o = obj(ctx_byte=9); o["extra"] = 1
        with self.assertRaises(ValueError):
            mod.acquire(o, hooks)
        self.assertEqual(calls, [])
        hooks, calls = make_hooks(); hooks["extra"] = 1
        with self.assertRaises(ValueError):
            mod.acquire(obj(ctx_byte=9), hooks)
        self.assertEqual(calls, [])
        hooks, calls = make_hooks()
        o = obj(ctx_byte=9); o["ctx"]["extra"] = 1
        with self.assertRaises(ValueError):
            mod.acquire(o, hooks)
        self.assertNotIn("lock", calls)
        hooks, calls = make_hooks()
        self.assertIn("lock", mod.acquire(obj(ctx_byte=9, typ=1), hooks)["events"])


class ObjectLoadOrderTests(unittest.TestCase):
    def test_gate_fields_loaded_before_prologue(self):
        # 0x606ca55/0x606ca6d/0x606ca85 precede the prologue call at
        # 0x606ca93, so a prologue rewriting them changes nothing.
        for rewrite in (lambda o: o.update(ctx=None),
                        lambda o: o.update(flag_nonzero=False),
                        lambda o: o["ctx"].update(byte=0)):
            hooks, _ = make_hooks(tls_byte=0, timer_values=(3, 8))
            o = obj(ctx_byte=5)
            hooks["prologue"] = lambda: rewrite(o)
            out = mod.acquire(o, hooks)
            self.assertEqual(out["events"], [
                "prologue", "begin", "now", "lock", "now", "observe"])

    def test_timer_compare_reloads_type_code_after_begin(self):
        # 0x606cafd cmpl $0x34,0x38(%rbx) follows the begin call,
        # while observe is passed the entry load (0x606cc25 r15d).
        hooks, calls = make_hooks(tls_byte=0, timer_values=(3, 8))
        o = obj(ctx_byte=5, typ=0x33)
        hooks["begin"] = lambda record: o.update(type_code=0x34)
        out = mod.acquire(o, hooks)
        self.assertEqual(out["events"], [
            "prologue", "begin", "now", "lock", "now", "observe"])
        self.assertEqual(calls[-1], ("observe", 0x33, 5))
        hooks, _ = make_hooks(tls_byte=0, timer_values=())
        o = obj(ctx_byte=5)
        hooks["begin"] = lambda record: o.update(type_code=0x33)
        out = mod.acquire(o, hooks)
        self.assertEqual(out["events"], ["prologue", "begin", "lock"])


if __name__ == "__main__":
    unittest.main()
