"""Tests for node #115 arena aligned allocation (tools/arena_allocate_aligned_115).

pytest-style with a plain-python __main__ runner (pytest is not installed
on this VM).  Every test drives the model end to end: inputs through the
windows to observable outputs (returned pointers and cursor/remaining/
end state), not only pinned constants.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from arena_allocate_aligned_115 import (
    ALIGNMENT,
    REPORT_FILE,
    REPORT_FORMAT,
    REPORT_LEVEL,
    Arena115,
    Hooks,
    TempString,
)
import arena_allocate_aligned_115 as tool


def make_arena(**kw):
    calls = []

    def grow(arena, size):
        calls.append(("grow", size))
        return kw.get("grow_result", 0)

    def new_block(arena, hint):
        calls.append(("new_block", hint))
        return kw.get("new_block_result", 0x10000)

    def report(level, logger, fmt, file, detail):
        calls.append(("report", level, logger, fmt, file, detail))
        if kw.get("report_raises"):
            raise RuntimeError("report failed")

    def build_string(errno_value):
        calls.append(("build_string", errno_value))
        if kw.get("build_raises"):
            raise RuntimeError("build failed")
        return TempString(kw.get("err_text", "No space"),
                          kw.get("data_ptr", 0x20000),
                          kw.get("aux", 0x40),
                          kw.get("is_sso", False))

    def dispose(tmp):
        calls.append(("dispose", tmp.data))

    def sized_delete(ptr, size):
        calls.append(("sized_delete", ptr, size))

    hooks = Hooks(grow=grow, new_block=new_block, report=report,
                  errno=lambda: kw.get("errno_value", 12),
                  build_string=build_string, dispose=dispose,
                  sized_delete=sized_delete)
    arena = Arena115(cursor=kw.get("cursor", 0x1000),
                     remaining=kw.get("remaining", 0x1000),
                     end=kw.get("end", 0),
                     gate=kw.get("gate", 0),
                     block_hint=kw.get("block_hint", 0x4000),
                     big_counter=kw.get("big_counter", 0),
                     hooks=hooks)
    return arena, calls


def test_fast_aligned_returns_cursor_and_advances():
    arena, _ = make_arena(cursor=0x1000, remaining=0x100)
    assert arena.allocate_aligned(0x30, 0, None) == 0x1000
    assert arena.cursor == 0x1030
    assert arena.remaining == 0xD0


def test_fast_misaligned_consumes_padding():
    arena, _ = make_arena(cursor=0x1003, remaining=0x100)
    assert arena.allocate_aligned(0x30, 0, None) == 0x1010
    assert arena.cursor == 0x1040
    assert arena.remaining == 0x100 - (0x30 + 0xD)


def test_fast_exact_fit_empties_remaining():
    arena, _ = make_arena(cursor=0x1000, remaining=0x40)
    assert arena.allocate_aligned(0x40, 0, None) == 0x1000
    assert arena.remaining == 0


def test_fast_insufficient_falls_to_slow_consume_install():
    arena, calls = make_arena(cursor=0x1000, remaining=0x10,
                              gate=0, new_block_result=0x20000,
                              block_hint=0x4000)
    assert arena.allocate_aligned(0x40, 0, None) == 0x20000
    assert ("new_block", 0x4000) in calls
    assert arena.cursor == 0x20040
    assert arena.end == 0x24000
    assert arena.remaining == 0x4000 - 0x40


def test_gate_clear_skips_grow_even_with_quantum():
    arena, calls = make_arena(cursor=0x1000, remaining=0x100, gate=0)
    assert arena.allocate_aligned(0x30, 0x1000, "logger") == 0x1000
    assert not [c for c in calls if c[0] == "grow"]


def test_quantum_zero_skips_grow():
    arena, calls = make_arena(cursor=0x1000, remaining=0x100, gate=0x2000)
    assert arena.allocate_aligned(0x30, 0, "logger") == 0x1000
    assert not [c for c in calls if c[0] == "grow"]


def test_size_zero_returns_aligned_ptr_consuming_pad_only():
    arena, calls = make_arena(cursor=0x1005, remaining=0x100, gate=0x2000)
    assert arena.allocate_aligned(0, 0x1000, "logger") == 0x1010
    assert arena.cursor == 0x1010
    assert arena.remaining == 0x100 - 0xB
    assert not [c for c in calls if c[0] == "grow"]


def test_grow_rounds_up_and_returns_block_untouched_state():
    arena, calls = make_arena(cursor=0x1000, remaining=0x100, gate=0x2000,
                              grow_result=0x30000)
    assert arena.allocate_aligned(100, 64, "logger") == 0x30000
    assert ("grow", 128) in calls
    assert arena.cursor == 0x1000
    assert arena.remaining == 0x100


def test_grow_rounding_boundaries():
    for size, quantum, want in ((128, 64, 128), (1, 4096, 4096),
                                (4097, 4096, 8192), (63, 64, 64)):
        arena, calls = make_arena(gate=0x2000, grow_result=0x30000)
        arena.allocate_aligned(size, quantum, None)
        assert ("grow", want) in calls, (size, quantum, calls)


def test_grow_failure_reports_then_retries_bump_and_frees_heap_temp():
    arena, calls = make_arena(cursor=0x1000, remaining=0x100, gate=0x2000,
                              grow_result=0, err_text="No space left",
                              data_ptr=0x20000, aux=0x40, is_sso=False)
    assert arena.allocate_aligned(0x30, 64, "my-logger") == 0x1000
    assert ("report", REPORT_LEVEL, "my-logger", REPORT_FORMAT,
            REPORT_FILE, "No space left") in calls
    assert ("sized_delete", 0x20000, 0x41) in calls
    assert arena.cursor == 0x1030


def test_grow_failure_with_sso_temp_frees_nothing():
    arena, calls = make_arena(cursor=0x1000, remaining=0x100, gate=0x2000,
                              grow_result=0, is_sso=True)
    arena.allocate_aligned(0x30, 64, None)
    assert not [c for c in calls if c[0] == "sized_delete"]


def test_grow_failure_then_insufficient_bump_goes_slow():
    arena, calls = make_arena(cursor=0x1000, remaining=0x10, gate=0x2000,
                              grow_result=0, new_block_result=0x20000,
                              block_hint=0x4000)
    assert arena.allocate_aligned(0x40, 64, None) == 0x20000
    assert arena.cursor == 0x20040
    assert arena.remaining == 0x4000 - 0x40


def test_report_raise_disposes_temp_and_propagates():
    arena, calls = make_arena(gate=0x2000, grow_result=0,
                              report_raises=True)
    try:
        arena.allocate_aligned(0x30, 64, None)
    except RuntimeError:
        pass
    else:
        raise AssertionError("expected RuntimeError")
    assert ("dispose", "No space") in calls
    assert arena.cursor == 0x1000
    assert arena.remaining == 0x1000


def test_slow_big_path_counts_and_tail_jumps_without_install():
    arena, calls = make_arena(block_hint=0x1000, big_counter=7,
                              new_block_result=0x50000)
    assert arena.slow_allocate(0x401, 1) == 0x50000
    assert ("new_block", 0x401) in calls
    assert arena.big_counter == 8
    assert arena.cursor == 0x1000
    assert arena.remaining == 0x1000


def test_slow_gate_grow_install_consume_and_no_consume():
    arena, _ = make_arena(gate=0x8000, block_hint=0x4000,
                          grow_result=0x30000)
    assert arena.slow_allocate(0x100, 1) == 0x30000
    assert arena.cursor == 0x30100
    assert arena.end == 0x38000
    assert arena.remaining == 0x8000 - 0x100
    arena2, _ = make_arena(gate=0x8000, block_hint=0x4000,
                           grow_result=0x30000)
    assert arena2.slow_allocate(0x100, 0) == 0x30000 + (0x8000 - 0x100)
    assert arena2.cursor == 0x30000
    assert arena2.end == 0x30000 + (0x8000 - 0x100)
    assert arena2.remaining == 0x8000 - 0x100


def test_slow_gate_grow_zero_falls_back_to_block_hint():
    arena, calls = make_arena(gate=0x8000, block_hint=0x4000,
                              grow_result=0, new_block_result=0x20000)
    assert arena.slow_allocate(0x100, 1) == 0x20000
    assert ("grow", 0x8000) in calls
    assert ("new_block", 0x4000) in calls
    assert arena.remaining == 0x4000 - 0x100


def test_slow_gate_clear_goes_straight_to_new_block():
    arena, calls = make_arena(gate=0, block_hint=0x4000,
                              new_block_result=0x20000)
    assert arena.slow_allocate(0x100, 1) == 0x20000
    assert not [c for c in calls if c[0] == "grow"]
    assert ("new_block", 0x4000) in calls


def test_slow_hint_equals_size_leaves_zero_remaining():
    # The block-hint guard (size > hint >> 2) rules out hint == size on
    # the new-block path, so this boundary is exercised via the grow
    # path, where the installed hint is the gate value itself.
    arena, _ = make_arena(gate=0x100, block_hint=0x4000,
                          grow_result=0x20000)
    arena.slow_allocate(0x100, 1)
    assert arena.remaining == 0
    assert arena.cursor == 0x20100


def test_failed_grow_reloads_hint_before_call_and_saves_it_for_install():
    arena, calls = make_arena(gate=0x8000, block_hint=0x4000)

    def grow(obj, size):
        calls.append(("grow", size))
        obj.block_hint = (1 << 64) + 0x3000
        return 1 << 64  # RAX is zero

    def new_block(obj, hint):
        calls.append(("new_block", hint))
        obj.block_hint = 0x2000
        return 0x10000

    arena.hooks.grow = grow
    arena.hooks.new_block = new_block
    assert arena.slow_allocate(0x100, 1) == 0x10000
    assert calls == [("grow", 0x8000), ("new_block", 0x3000)]
    assert (arena.cursor, arena.remaining, arena.end) == (0x10100, 0x2F00, 0x13000)


def test_slow_consume_flag_read_at_byte_width():
    # test %r13b,%r13b at 0x605d713: consume 0x100 has low byte 0,
    # so the install takes the consume-clear arm (cursor = block
    # start, end = block + remaining, returning block + remaining
    # per add %rdx,%rax at 0x605d757); 0x101 takes the set arm.
    arena, _ = make_arena(gate=0, block_hint=0x4000,
                          new_block_result=0x20000)
    assert arena.slow_allocate(0x100, 0x100) == 0x20000 + (0x4000 - 0x100)
    assert arena.cursor == 0x20000
    assert arena.remaining == 0x4000 - 0x100
    assert arena.end == 0x20000 + arena.remaining
    arena, _ = make_arena(gate=0, block_hint=0x4000,
                          new_block_result=0x20000)
    assert arena.slow_allocate(0x100, 0x101) == 0x20000
    assert arena.cursor == 0x20100
    assert arena.end == 0x24000


def test_slow_consume_clear_returns_high_slice_disjoint_from_next_bump():
    # 0x605d750..0x605d769: when consume low byte is 0, %rax is
    # updated by `add %rdx,%rax` (0x605d757) before `mov %rax,0x8c0(%rbx)`
    # and `ret`, handing back the high slice [block + remaining, block + hint)
    # so the next bump from cursor == block does not overlap it.
    arena, _ = make_arena(gate=0, block_hint=0x4000,
                          new_block_result=0x20000)
    first = arena.slow_allocate(0x100, 0)
    assert first == 0x23F00
    assert arena.cursor == 0x20000
    assert arena.end == 0x23F00
    assert arena.remaining == 0x3F00
    second = arena.allocate_aligned(0x100, 0, None)
    assert second == 0x20000
    assert second + 0x100 <= first
    assert arena.cursor == 0x20100
    assert arena.remaining == 0x3E00
    # Edge: hint == size leaves remaining == 0, so block + remaining == block.
    arena2, _ = make_arena(gate=0x100, block_hint=0x4000,
                           grow_result=0x30000)
    assert arena2.slow_allocate(0x100, 0) == 0x30000
    assert (arena2.cursor, arena2.end, arena2.remaining) == (0x30000, 0x30000, 0)


def test_qword_fields_and_args_wrap_at_native_width():
    # Gate/quantum are qwords: 2**64 reads back as 0, so the grow
    # path is skipped either way and the bump path runs.
    arena, calls = make_arena(cursor=0x1000, remaining=0x100,
                              gate=1 << 64)
    assert arena.allocate_aligned(0x30, 0x1000, "logger") == 0x1000
    assert not [c for c in calls if c[0] == "grow"]
    arena, calls = make_arena(cursor=0x1000, remaining=0x100,
                              gate=0x2000)
    assert arena.allocate_aligned(0x30, 1 << 64, "logger") == 0x1000
    assert not [c for c in calls if c[0] == "grow"]
    # Rounding wraps mod 2**64: size 2**64-1 at quantum 2**63
    # rounds to 2 * 2**63 == 0 in the div/imul sequence.
    arena, calls = make_arena(gate=0x2000, grow_result=0x30000)
    assert arena.allocate_aligned((1 << 64) - 1, 1 << 63,
                                  "logger") == 0x30000
    assert ("grow", 0) in calls
    # Bump arithmetic wraps: cursor 2**64-8 pads 8 to return 0.
    arena, _ = make_arena(cursor=(1 << 64) - 8, remaining=0x100)
    assert arena.allocate_aligned(0x10, 0, None) == 0
    assert arena.cursor == 0x10
    assert arena.remaining == 0x100 - 0x18


def test_packet_records():
    here = os.path.dirname(os.path.abspath(__file__))
    packet = os.path.join(here, "..", "research", "work-items",
                          "RE-001-arena-allocate-aligned-115", "records.json")
    records = json.load(open(packet))
    assert records["windows"]["main"]["start"] == "0x605d7b0"
    assert records["windows"]["main"]["end"] == "0x605d926"
    assert records["windows"]["main"]["size_bytes"] == 374
    assert records["windows"]["slow"]["start"] == "0x605d6c0"
    assert records["windows"]["slow"]["size_bytes"] == 197
    assert records["artifact_sha256"] == (
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
    assert records["report"]["format"] == REPORT_FORMAT
    assert records["report"]["file"] == REPORT_FILE
    assert "0x5f11f0e" in records["census"]["main"]["direct_calls"]
    assert "0x605d88d" in records["census"]["slow"]["tail_jumps"]



def test_native_width_exactness():
    # Bool size/quantum/consume/hook results must not alias 1; the
    # quantum is unread on the gate-clear bump arm.
    arena, calls = make_arena(cursor=0x1000, remaining=0x100, gate=0)
    assert arena.allocate_aligned(0x30, True, None) == 0x1000
    arena, calls = make_arena(cursor=0x1000, remaining=0x100, gate=1,
                              grow_result=True)
    for fn in (lambda: arena.allocate_aligned(True, 16, None),
               lambda: arena.allocate_aligned(0x30, True, None),
               lambda: arena.allocate_aligned(0x30, 16, None),
               lambda: arena.slow_allocate(0x30, True),
               lambda: Arena115(cursor=True)):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("bool qword/byte field not refused")
    arena, _ = make_arena(cursor=0x1000, remaining=0x100, gate=1 << 64)
    assert arena.allocate_aligned(0x30, 16, None) == 0x1000


def test_missing_slots_and_dead_hooks_refuse_cleanly():
    # A slot deleted after construction refuses with ValueError
    # before any field write lands, instead of a raw
    # AttributeError part-way through the window; slots on arms
    # the binary does not read stay unread.
    arena, _ = make_arena(cursor=0x1000, remaining=0x100, gate=0)
    del arena.gate
    try:
        arena.allocate_aligned(0x30, 16, None)
    except ValueError:
        pass
    else:
        raise AssertionError("missing gate slot not refused")
    assert arena.cursor == 0x1000 and arena.remaining == 0x100
    arena, _ = make_arena(cursor=0x1000, remaining=0x100,
                          block_hint=0x1000)
    del arena.big_counter  # unread on the non-big slow arm
    assert arena.slow_allocate(0x30, 1) == 0x10000
    arena, _ = make_arena(block_hint=0x40)
    del arena.big_counter  # read (and incremented) on the big arm
    try:
        arena.slow_allocate(0x30, 1)
    except ValueError:
        pass
    else:
        raise AssertionError("missing big_counter slot not refused")
    arena, _ = make_arena(cursor=0x1000, remaining=0x100, gate=1)
    arena.hooks.grow = None
    try:
        arena.allocate_aligned(0x30, 16, None)
    except ValueError:
        pass
    else:
        raise AssertionError("non-callable grow hook not refused")
    arena, _ = make_arena(cursor=0x1000, remaining=0x100, gate=0)
    arena.hooks.grow = None  # unread on the gate-clear bump arm
    assert arena.allocate_aligned(0x30, 16, None) == 0x1000


def test_slow_null_new_block_is_not_installed():
    # A zero new_block result (including the wide spelling 2**64,
    # which reads as zero at qword width) is a failed allocation:
    # installing it set cursor=0x100, end=0x4000 and
    # remaining=0x3f00 around address 0, so the next bump handed
    # out 0x100. Refuse with every field untouched. The big-path
    # tail jump installs nothing, so its null result still passes
    # through (with the counter incremented, as before).
    for result in (0, 1 << 64):
        arena, calls = make_arena(cursor=0x1000, remaining=0x10,
                                  end=0x2000, gate=0,
                                  new_block_result=result,
                                  block_hint=0x4000)
        try:
            arena.slow_allocate(0x100, 1)
        except ValueError:
            pass
        else:
            raise AssertionError("null block installed")
        assert ("new_block", 0x4000) in calls
        assert (arena.cursor, arena.remaining, arena.end) == (
            0x1000, 0x10, 0x2000)
    arena, _ = make_arena(block_hint=0x1000, big_counter=7,
                          new_block_result=0)
    assert arena.slow_allocate(0x401, 1) == 0
    assert arena.big_counter == 8
    assert (arena.cursor, arena.remaining) == (0x1000, 0x1000)


def test_temp_string_spellings_are_refused():
    # is_sso is the exact data_ptr == object+0x10 outcome: a truthy
    # 1/"false" must not skip the sized delete of a heap temp, and
    # non-text data must not reach the report detail slot. Both
    # refusals dispose the temp (landing pad) and leave the arena
    # untouched, with no report/sized_delete call.
    for kw in ({"is_sso": 1}, {"is_sso": "false"}, {"is_sso": 0},
               {"err_text": 123}, {"err_text": b"No space"}):
        arena, calls = make_arena(cursor=0x1000, remaining=0x100,
                                  gate=0x2000, grow_result=0, **kw)
        try:
            arena.allocate_aligned(0x30, 64, None)
        except ValueError:
            pass
        else:
            raise AssertionError("inexact temp string accepted: %r" % (kw,))
        assert [c[0] for c in calls] == ["grow", "build_string", "dispose"], calls
        assert (arena.cursor, arena.remaining) == (0x1000, 0x100)
    # data_ptr is the qword handed to operator delete: bool/float
    # spellings refuse after the report, before sized_delete/bump.
    for ptr in (True, float(0x20000), "0x20000"):
        arena, calls = make_arena(cursor=0x1000, remaining=0x100,
                                  gate=0x2000, grow_result=0,
                                  data_ptr=ptr, is_sso=False)
        try:
            arena.allocate_aligned(0x30, 64, None)
        except ValueError:
            pass
        else:
            raise AssertionError("inexact data_ptr accepted: %r" % (ptr,))
        assert not [c for c in calls if c[0] == "sized_delete"], calls
        assert (arena.cursor, arena.remaining) == (0x1000, 0x100)
    # Exact spellings still report, free, and bump as before; a
    # wide data_ptr reads at qword width like aux.
    arena, calls = make_arena(cursor=0x1000, remaining=0x100,
                              gate=0x2000, grow_result=0,
                              data_ptr=(1 << 64) + 0x20000, is_sso=False)
    assert arena.allocate_aligned(0x30, 64, None) == 0x1000
    assert ("sized_delete", 0x20000, 0x41) in calls


def test_install_block_must_hold_the_allocation():
    # The installed block spans [block, block + hint) and must hold
    # the size-byte allocation. The grow arm installs the gate
    # value as the hint, so a gate below the request installed a
    # block smaller than the allocation: remaining wrapped to
    # nearly 2**64, the cursor parked past the block end, and the
    # next bump handed out pointers beyond the block. A block
    # whose span wraps the address space likewise installed an
    # end below the block start. Refuse both spellings with every
    # field untouched; hint == size and a span ending exactly at
    # 2**64 - 1 still install.
    for kw, size, consume in (
            (dict(gate=0x80, grow_result=0x20000), 0x100, 1),
            (dict(gate=0x80, grow_result=0x20000), 0x100, 0),
            (dict(gate=0xFF, grow_result=0x20000), 0x100, 1),
            (dict(gate=0, new_block_result=(1 << 64) - 1 - 0x100), 0x100, 1),
            (dict(gate=0x8000, grow_result=(1 << 64) - 1 - 0x100), 0x100, 1)):
        arena, _ = make_arena(end=0x2000, **kw)
        try:
            arena.slow_allocate(size, consume)
        except ValueError:
            pass
        else:
            raise AssertionError("unspellable install accepted: %r" % (kw,))
        assert (arena.cursor, arena.remaining, arena.end) == (
            0x1000, 0x1000, 0x2000)
    arena, _ = make_arena(gate=0x100, grow_result=0x20000)
    assert arena.slow_allocate(0x100, 1) == 0x20000
    assert (arena.cursor, arena.remaining, arena.end) == (
        0x20100, 0, 0x20100)
    arena, _ = make_arena(gate=0, block_hint=0x4000,
                          new_block_result=(1 << 64) - 1 - 0x4000)
    assert arena.slow_allocate(0x100, 1) == (1 << 64) - 1 - 0x4000
    assert arena.end == (1 << 64) - 1
    assert arena.remaining == 0x4000 - 0x100



def test_pinned_constants_refused_0015():
    # MASK64=255 read a 0x100 size as 0; ALIGNMENT=1 handed
    # out the misaligned cursor itself; REPORT_LEVEL=0 /
    # REPORT_FORMAT='' / REPORT_FILE='' spelled the huge-TLB
    # failure report at another level/format/file.
    saved = {name: getattr(tool, name) for name in (
        'MASK64', 'ALIGNMENT', 'REPORT_LEVEL', 'REPORT_FORMAT',
        'REPORT_FILE')}
    try:
        cases = []
        arena, _ = make_arena(cursor=0x1000, remaining=0x1000)
        cases.append(('MASK64', 255,
                      lambda: arena.allocate_aligned(0x100, 0, None)))
        arena, _ = make_arena(cursor=0x1003, remaining=0x100)
        cases.append(('ALIGNMENT', 1,
                      lambda: arena.allocate_aligned(0x30, 0, None)))
        for field, bad in (('REPORT_LEVEL', 0),
                           ('REPORT_FORMAT', ''),
                           ('REPORT_FILE', '')):
            arena, _ = make_arena(cursor=0x1000, remaining=0x100,
                                  gate=0x2000)
            cases.append((field, bad, (
                lambda arena=arena:
                arena.allocate_aligned(0x30, 0x1000, "logger"))))
        for field, bad, call in cases:
            setattr(tool, field, bad)
            try:
                try:
                    call()
                except ValueError as exc:
                    assert "not the pinned value" in str(exc), exc
                else:
                    raise AssertionError(
                        "tampered %s accepted" % field)
            finally:
                setattr(tool, field, saved[field])
    finally:
        for name, value in saved.items():
            setattr(tool, name, value)
    arena, _ = make_arena(cursor=0x1003, remaining=0x100)
    assert arena.allocate_aligned(0x30, 0, None) == 0x1010
    arena, calls = make_arena(cursor=0x1000, remaining=0x100,
                              gate=0x2000)
    assert arena.allocate_aligned(0x30, 0x1000, "logger") == 0x1000
    assert ("report", REPORT_LEVEL, "logger", REPORT_FORMAT,
            REPORT_FILE, "No space") in calls

TESTS = [v for k, v in sorted(globals().items()) if k.startswith("test_")]


def main():
    failed = 0
    for test in TESTS:
        try:
            test()
        except Exception as exc:  # noqa: BLE001 - report and continue
            failed += 1
            print("FAIL", test.__name__, ":", exc)
        else:
            print("PASS", test.__name__)
    print("%d passed, %d failed" % (len(TESTS) - failed, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
