import os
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


class InstrumentedAcquire6ca40115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'tools', 'instrumented_acquire_6ca40_115.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        hooks = {'tls_byte': 0, 'counter': [0], 'prologue': lambda: None, 'lock': lambda: None}
        with self.assertRaises(ValueError):
            tool.acquire('ab', dict(hooks))
        with self.assertRaises(ValueError):
            tool.acquire({'ctx': None, 'flag_nonzero': False, 'type_code': 0x33}, 'ab')
        with self.assertRaises(ValueError):
            tool._exact(1, True, 'x')
        out = tool.acquire({'ctx': None, 'flag_nonzero': False, 'type_code': 0x33}, dict(hooks))
        self.assertEqual(out['events'], ['prologue', 'lock'])
        tool._exact_tables()


if __name__ == "__main__":
    unittest.main()
