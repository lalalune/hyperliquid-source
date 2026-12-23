"""Regression: sync115 run_case must report the writer state as it
stood when the stack canary was checked, not the entry state.

The canary is checked before every return (and in the .cold
cleanup), i.e. after Flush/SyncInternal have run and after
seen_error was set / pending_sync was cleared. The old handler
reported seen_error/pending_sync from the inputs and
flush_called/sync_internal_called=False unconditionally.
"""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "sync115", ROOT / "tools" / "sync115.py")
sync115 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sync115)


def _case(**kw):
    inputs = {
        "seen_error": False,
        "pending_sync": True,
        "io_tracer": None,
        "fs_tracer": {"target": {"use_direct_io": False}},
        "use_fsync": False,
        "flush_result": sync115._ok_status(),
        "sync_result": sync115._ok_status(),
        "canary_ok": False,
    }
    inputs.update(kw)
    return sync115.run_case(inputs)


def test_bad_canary_after_ok_sync_reports_cleared_pending():
    out = _case()
    assert out["outcome"] == "stack_check_failed"
    assert out["pending_sync"] is False
    assert out["effective"] == "target"
    assert out["flush_called"] is True
    assert out["sync_internal_called"] is True


def test_bad_canary_after_flush_failure_reports_seen_error():
    out = _case(flush_result=sync115._status(
        5, message="Flush failed: I/O error"))
    assert out["seen_error"] is True
    assert out["flush_called"] is True
    assert out["sync_internal_called"] is False


def test_bad_canary_after_sync_failure_reports_seen_error():
    out = _case(sync_result=sync115._status(
        5, message="Sync failed: I/O error"))
    assert out["seen_error"] is True
    assert out["flush_called"] is True
    assert out["sync_internal_called"] is True


def test_bad_canary_in_sync_throw_cleanup_reports_sync_called():
    out = _case(sync_throws=True, sync_result=None)
    assert out["seen_error"] is False
    assert out["pending_sync"] is True
    assert out["flush_called"] is True
    assert out["sync_internal_called"] is True


def test_bad_canary_direct_io_skip_reports_cleared_pending():
    out = _case(fs_tracer={"target": {"use_direct_io": True}})
    assert out["pending_sync"] is False
    assert out["effective"] == "target"
    assert out["flush_called"] is True
    assert out["sync_internal_called"] is False


def test_bad_canary_prev_error_path_calls_nothing():
    out = _case(seen_error=True)
    assert out["seen_error"] is True
    assert out["pending_sync"] is True
    assert out["effective"] is None
    assert out["flush_called"] is False
    assert out["sync_internal_called"] is False
