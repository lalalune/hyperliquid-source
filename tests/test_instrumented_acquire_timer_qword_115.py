"""Timer results / elapsed / TLS counter are qwords (#115 model)."""
import importlib.util
import pathlib

_path = (pathlib.Path(__file__).resolve().parents[1]
         / "tools" / "instrumented_acquire_6ca40_115.py")
_spec = importlib.util.spec_from_file_location(
    "instrumented_acquire_6ca40_115", _path)
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)
acquire = _mod.acquire
MASK64 = (1 << 64) - 1


def run(values, counter=0):
    it = iter(values)
    observed = []
    hooks = {
        "global_nonzero": False,
        "tls_byte": 10,
        "counter": [counter],
        "now": lambda: next(it),
        "observe": lambda ctx, tc, elapsed: observed.append(elapsed),
    }
    obj = {"ctx": {"byte": 10}, "flag_nonzero": True, "type_code": 0x34}
    return acquire(obj, hooks), observed


def test_first_timer_2_pow_64_is_qword_zero_and_skips_arm():
    result, observed = run([2 ** 64])
    assert result["events"] == ["prologue", "begin", "now", "lock"]
    assert result["guard_dispose_on_unwind"] is False
    assert result["counter"] == 0
    assert observed == []


def test_wide_second_timer_elapsed_wraps_to_qword():
    result, observed = run([100, 160 + 2 ** 64])
    assert observed == [60]
    assert result["counter"] == 60


def test_counter_add_wraps_at_qword():
    result, observed = run([100, 160], counter=MASK64 - 10)
    assert observed == [60]
    assert result["counter"] == 49


def test_bool_and_float_timer_results_refused():
    for bad in (True, 100.0):
        try:
            run([bad, 160])
        except ValueError:
            pass
        else:
            raise AssertionError("timer %r must be refused" % (bad,))


def test_in_width_timer_unchanged():
    result, observed = run([100, 160])
    assert result["events"] == [
        "prologue", "begin", "now", "lock", "now", "observe"]
    assert result["guard_dispose_on_unwind"] is True
    assert observed == [60]
    assert result["counter"] == 60
