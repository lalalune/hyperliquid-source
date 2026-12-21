"""Tests for tools/twin_guarded_query_553c0_55520_115.py (RE-001).

The inner query is a test input in every case: the model pins the twin
wrapper only, never the inner query's computation. pytest is not
installed on this VM, so these functions are also invocable directly.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from twin_guarded_query_553c0_55520_115 import (  # noqa: E402
    Holder, Triple, guarded_query, probe_call)


def _inner(code=11, tag=5, ptr="new-ptr"):
    calls = []

    def run(flag, key_struct, caller_arg, key16, pair16):
        calls.append((flag, key_struct, caller_arg, key16, pair16))
        return Triple(code, tag, ptr)

    run.calls = calls
    return run


def test_flag_zero_returns_zeroed_output_without_mutex_or_inner():
    holder = Holder(flag=None)
    out = Triple(code=7, tag=3, ptr="stale")
    inner = _inner()
    result = guarded_query(holder, out, inner, "ks", "ca", "k16", "p16")
    assert result is out
    assert (out.code, out.tag, out.ptr) == (0, 0, None)
    assert holder.ops == [] and inner.calls == [] and holder.freed == []


def test_entry_zeroing_drops_incoming_pointer_without_free():
    holder = Holder(flag=None)
    out = Triple(code=1, tag=1, ptr="stale")
    guarded_query(holder, out, _inner(), "ks", "ca", "k16", "p16")
    assert out.ptr is None and holder.freed == []


def test_happy_path_moves_temp_and_releases_in_order():
    holder = Holder(flag="flag-obj")
    out = Triple()
    inner = _inner(code=11, tag=5, ptr="new-ptr")
    guarded_query(holder, out, inner, "ks", "ca", "k16", "p16")
    assert (out.code, out.tag, out.ptr) == (11, 5, "new-ptr")
    assert holder.ops == ["acquire", "inner", "release"]
    assert holder.locked is False
    assert holder.freed == []  # the twin's conditional free never fires
    assert inner.calls == [("flag-obj", "ks", "ca", "k16", "p16")]


def test_temp_slots_cleared_after_move():
    holder = Holder(flag="f")
    temp_holder = []

    def inner(flag, ks, ca, k16, p16):
        temp = Triple(code=2, tag=4, ptr="p")
        temp_holder.append(temp)
        return temp

    out = Triple()
    guarded_query(holder, out, inner, "ks", "ca", "k16", "p16")
    assert (temp_holder[0].code, temp_holder[0].tag, temp_holder[0].ptr) == (0, 0, None)
    assert out.ptr == "p"


def test_reread_null_releases_without_inner_call():
    holder = Holder(flag="f", flag_at_reread=None)
    out = Triple()
    inner = _inner()
    guarded_query(holder, out, inner, "ks", "ca", "k16", "p16")
    assert (out.code, out.tag, out.ptr) == (0, 0, None)
    assert holder.ops == ["acquire", "release"]
    assert inner.calls == [] and holder.locked is False


def test_inner_exception_releases_and_rethrows_with_zeroed_output():
    holder = Holder(flag="f")
    out = Triple()

    def boom(flag, ks, ca, k16, p16):
        raise RuntimeError("inner failed")

    try:
        guarded_query(holder, out, boom, "ks", "ca", "k16", "p16")
    except RuntimeError:
        pass
    else:
        raise AssertionError("expected the inner exception to propagate")
    assert (out.code, out.tag, out.ptr) == (0, 0, None)
    assert holder.ops == ["acquire", "release"]
    assert holder.locked is False


def test_both_twins_share_wrapper_behavior():
    for inner_ptr in ("ptr-a", "ptr-b"):
        holder = Holder(flag="f")
        out = Triple()
        guarded_query(holder, out, _inner(ptr=inner_ptr), "ks", "ca", "k16", "p16")
        assert out.ptr == inner_ptr and holder.ops == ["acquire", "inner", "release"]


def test_scalar_fields_move_exactly_including_u16_boundary():
    holder = Holder(flag="f")
    out = Triple()
    guarded_query(holder, out, _inner(code=-1, tag=0xFFFF, ptr=None),
                  "ks", "ca", "k16", "p16")
    assert (out.code, out.tag, out.ptr) == (-1, 0xFFFF, None)


def test_probe_call_frees_returned_pointer():
    holder = Holder(flag="f")
    out = Triple()
    freed = probe_call(holder, out, _inner(ptr="ret-ptr"), "ks", "ca", "k16", "p16")
    assert freed == "ret-ptr" and holder.freed == ["ret-ptr"]


def test_probe_call_frees_nothing_on_flag_zero():
    holder = Holder(flag=None)
    out = Triple()
    assert probe_call(holder, out, _inner(), "ks", "ca", "k16", "p16") is None
    assert holder.freed == []


def test_probe_call_frees_nothing_when_inner_ptr_null():
    holder = Holder(flag="f")
    out = Triple()
    assert probe_call(holder, out, _inner(ptr=None), "ks", "ca", "k16", "p16") is None
    assert holder.freed == []


def test_probe_call_frees_nothing_when_inner_ptr_zero_qword():
    # The returned pointer is a qword slot: 0 and wide spellings
    # wrapping to it are the same null as None, so delete[] is
    # never recorded for them.
    for ptr in (0, 1 << 64):
        holder = Holder(flag="f")
        out = Triple()
        assert probe_call(holder, out, _inner(ptr=ptr),
                          "ks", "ca", "k16", "p16") is None
        assert holder.freed == []


def test_output_pointer_identity_is_move_not_copy():
    holder = Holder(flag="f")
    token = object()
    out = Triple()
    guarded_query(holder, out, _inner(ptr=token), "ks", "ca", "k16", "p16")
    assert out.ptr is token



def test_record_fields_move_at_native_width():
    holder = Holder(flag="f")
    out = Triple()
    inner = _inner(code=(1 << 32) - 1, tag=(1 << 16) + 5, ptr="p")
    guarded_query(holder, out, inner, "ks", "ca", "k16", "p16")
    assert (out.code, out.tag, out.ptr) == (-1, 5, "p")
    # A zero qword flag slot is null, however spelled.
    holder = Holder(flag=1 << 64)
    out = Triple(code=7, tag=3, ptr="stale")
    inner = _inner()
    guarded_query(holder, out, inner, "ks", "ca", "k16", "p16")
    assert (out.code, out.tag, out.ptr) == (0, 0, None)
    assert inner.calls == [] and holder.ops == []
    # Malformed code/tag: refused before either store, temp intact.
    holder = Holder(flag="f")
    out = Triple()
    temp = Triple(code=True, tag=5, ptr="p")
    try:
        guarded_query(holder, out, lambda *a: temp, "ks", "ca", "k16", "p16")
        raise AssertionError("bool code did not raise")
    except ValueError:
        pass
    assert (out.code, out.tag, out.ptr) == (0, 0, None)
    assert (temp.code, temp.tag, temp.ptr) == (True, 5, "p")
    assert holder.ops == ["acquire", "inner", "release"]


def test_exact_holder_out_inner_and_temp_shapes_refuse():
    def refuses(fn):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError("expected ValueError")

    class Fake:
        flag = "f"
        locked = False
        ops = []
        freed = []

        def zero(self):
            pass

    out = Triple(code=7, tag=3, ptr="stale")
    refuses(lambda: guarded_query(Fake(), out, _inner(),
                                  "ks", "ca", "k16", "p16"))
    assert (out.code, out.tag, out.ptr) == (7, 3, "stale"), \
        "refused holder left the output untouched"
    holder = Holder(flag="f")
    refuses(lambda: guarded_query(holder, Fake(), _inner(),
                                  "ks", "ca", "k16", "p16"))
    assert holder.ops == [] and holder.locked is False
    holder = Holder(flag="f")
    holder.ops = ()
    refuses(lambda: guarded_query(holder, Triple(), _inner(),
                                  "ks", "ca", "k16", "p16"))
    # A holder that is not unlocked at entry (pre-locked, or with
    # a deleted ops/locked slot) refuses before the zeroing.
    for spoil in (lambda h: setattr(h, "locked", True),
                  lambda h: delattr(h, "ops"),
                  lambda h: delattr(h, "locked")):
        holder = Holder(flag="f")
        spoil(holder)
        out = Triple(code=7, tag=3, ptr="stale")
        refuses(lambda h=holder, o=out: guarded_query(
            h, o, _inner(), "ks", "ca", "k16", "p16"))
        assert (out.code, out.tag, out.ptr) == (7, 3, "stale")
    # Non-callable inner: unread on the null-flag arm, refused
    # on the live arm with the mutex released and output zeroed.
    holder = Holder(flag=None)
    out = Triple(code=7, tag=3, ptr="stale")
    assert guarded_query(holder, out, 42, "ks", "ca", "k16", "p16") is out
    assert (out.code, out.tag, out.ptr) == (0, 0, None)
    holder = Holder(flag="f")
    out = Triple(code=7, tag=3, ptr="stale")
    refuses(lambda: guarded_query(holder, out, 42,
                                  "ks", "ca", "k16", "p16"))
    assert holder.ops == ["acquire", "release"]
    assert holder.locked is False
    assert (out.code, out.tag, out.ptr) == (0, 0, None)
    # Fake temp, aliased temp, and bool/float pointer refuse
    # before the move; the output stays zeroed.
    for make_temp in (lambda out: {"code": 1, "tag": 2, "ptr": "p"},
                      lambda out: out,
                      lambda out: Triple(code=1, tag=2, ptr=False),
                      lambda out: Triple(code=1, tag=2, ptr=0.0)):
        holder = Holder(flag="f")
        out = Triple()
        refuses(lambda mt=make_temp, h=holder, o=out: guarded_query(
            h, o, lambda *a: mt(o), "ks", "ca", "k16", "p16"))
        assert (out.code, out.tag, out.ptr) == (0, 0, None)
        assert holder.ops == ["acquire", "inner", "release"]


def test_inner_mutating_modelled_state_refuses_and_restores():
    # The inner query must not respell the state the move reads:
    # mutating out.ptr fired the conditional delete[] the binary
    # never fires, replacing holder.freed crashed raw after the
    # move, and forging holder.ops rewrote the mutex sequence.
    def refuses(inner):
        holder = Holder(flag="f")
        out = Triple(code=7, tag=3, ptr="stale")
        try:
            guarded_query(holder, out, inner(holder, out),
                          "ks", "ca", "k16", "p16")
        except ValueError:
            pass
        else:
            raise AssertionError("mutating inner did not raise")
        assert (out.code, out.tag, out.ptr) == (0, 0, None)
        assert holder.ops == ["acquire", "release"]
        assert holder.freed == [] and holder.locked is False

    def mutate_out(holder, out):
        def inner(*args):
            out.ptr = "injected"
            return Triple(code=11, tag=5, ptr="new-ptr")
        return inner

    def replace_freed(holder, out):
        def inner(*args):
            out.ptr = "injected"
            holder.freed = ()
            return Triple(code=11, tag=5, ptr="new-ptr")
        return inner

    def forge_ops(holder, out):
        def inner(*args):
            holder.ops.clear()
            holder.ops.append("forged")
            return Triple(code=11, tag=5, ptr="new-ptr")
        return inner

    def unlock(holder, out):
        def inner(*args):
            holder.locked = False
            return Triple(code=11, tag=5, ptr="new-ptr")
        return inner

    def deleter(which, attr):
        # Deleting a modelled attribute respells it like
        # replacing it: ValueError-and-restore, no AttributeError.
        def make(holder, out):
            def inner(*args):
                delattr(holder if which == "holder" else out, attr)
                return Triple(code=11, tag=5, ptr="new-ptr")
            return inner
        return make

    for inner in (mutate_out, replace_freed, forge_ops, unlock,
                  deleter("holder", "ops"), deleter("holder", "freed"),
                  deleter("holder", "locked"), deleter("out", "code"),
                  deleter("out", "tag"), deleter("out", "ptr")):
        refuses(inner)
    # An int-subclass pointer aliases the qword null test.
    class Aliased(int):
        def __and__(self, other):
            return 0

    holder = Holder(flag="f")
    out = Triple()
    try:
        guarded_query(holder, out,
                      lambda *a: Triple(code=1, tag=1, ptr=Aliased(0x1000)),
                      "ks", "ca", "k16", "p16")
    except ValueError:
        pass
    else:
        raise AssertionError("aliased pointer did not raise")
    assert (out.code, out.tag, out.ptr) == (0, 0, None)
    assert holder.freed == []
    # A str-subclass pointer spells a token it is not, likewise.
    class AliasedStr(str):
        pass

    holder = Holder(flag="f")
    out = Triple()
    try:
        guarded_query(holder, out,
                      lambda *a: Triple(code=1, tag=1, ptr=AliasedStr("p")),
                      "ks", "ca", "k16", "p16")
    except ValueError:
        pass
    else:
        raise AssertionError("str-subclass pointer did not raise")
    assert (out.code, out.tag, out.ptr) == (0, 0, None)
    assert holder.freed == []
    # Control: an honest inner still moves exactly as before.
    holder = Holder(flag="f")
    out = Triple()
    guarded_query(holder, out, _inner(), "ks", "ca", "k16", "p16")
    assert (out.code, out.tag, out.ptr) == (11, 5, "new-ptr")
    assert holder.ops == ["acquire", "inner", "release"]
    assert holder.freed == []


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for test in tests:
        test()
    print(f"{len(tests)} model tests pass")
