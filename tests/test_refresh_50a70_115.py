"""Tests for the node #115 refresh model (0x5d50a70).

Target-grounded expectations: the +0x700 enter/exit calls,
the +0x1938 counter fast/slow paths and single increment,
the two temp initializations, the flag-gated second build
and merge, the +0x1930 pointer refresh with the vtable
disposal rule (delete size 0x10 on the relocated global,
otherwise a vtable call), the teardown order, the virtual
finish calls, and the input guards. Run from the repository
root:

    python3 tests/test_refresh_50a70_115.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from refresh_50a70_115 import (BUILD_CALLEE, COUNTER_OFFSET,
                               DELETE_SIZE, ENTER_CALLEE,
                               EXIT_CALLEE, FIELD_1100, FIELD_D40,
                               FIELD_F50, FLAG_OFFSET,
                               GLOBAL_ADDRESS, GLOBAL_VALUE,
                               LOCK_OFFSET, MERGE_CALLEE,
                               PTR_OFFSET, REFRESH_CALLEE,
                               TEMP_INIT_08, TEMP_INIT_50,
                               TEMP_INIT_60,
                               TEMP_UNINITIALIZED, TEARDOWN_CALLEE,
                               VTABLE_SLOT_FINISH,
                               VTABLE_SLOT_PRODUCE, Dest, Source,
                               dispose_pointer, init_temp, refresh)

CHECKS = []


def check(name, condition):
    if not condition:
        raise AssertionError("failed: %s" % name)
    CHECKS.append(name)


class Hooks:
    """Records every observable step; vtable1 returns a
    preset value per pointer."""

    def __init__(self, vtable_map=None, refresh_result="new",
                 produce_result=None, counter_hook=None):
        self.events = []
        self.vtable_map = vtable_map or {}
        self.refresh_result = refresh_result
        self.produce_result = produce_result
        self.counter_hook = counter_hook

    def enter(self, lock):
        self.events.append(("enter", ENTER_CALLEE, lock))

    def exit(self, lock):
        self.events.append(("exit", EXIT_CALLEE, lock))

    def build(self, field, temp, lock):
        self.events.append(("build", BUILD_CALLEE, field))
        if self.counter_hook is not None:
            self.counter_hook()

    def merge(self, field, temp):
        self.events.append(("merge", MERGE_CALLEE, field))

    def refresh(self, field):
        self.events.append(("refresh", REFRESH_CALLEE, field))
        return self.refresh_result

    def teardown(self, temp):
        self.events.append(("teardown", TEARDOWN_CALLEE,
                            temp.fields[0x50]))

    def virtual300(self, dest, source, zero):
        self.events.append(("virtual300", VTABLE_SLOT_FINISH, zero))

    def virtual318(self, source):
        self.events.append(("virtual318", VTABLE_SLOT_PRODUCE))
        return self.produce_result

    def vtable1(self, ptr):
        return self.vtable_map.get(ptr, GLOBAL_VALUE)

    def delete(self, ptr, size):
        self.events.append(("delete", ptr, size))

    def delete_array(self, ptr):
        self.events.append(("delete_array", ptr))

    def call_vtable1(self, ptr, value):
        self.events.append(("call_vtable1", ptr, value))


def kinds(events):
    return [event[0] for event in events]


def main():
    check("enter callee", ENTER_CALLEE == 0x606CA40)
    check("exit callee", EXIT_CALLEE == 0x60D52F0)
    check("lock offset", LOCK_OFFSET == 0x700)
    check("build callee", BUILD_CALLEE == 0x5FCBF90)
    check("merge callee", MERGE_CALLEE == 0x5FCBDA0)
    check("refresh callee", REFRESH_CALLEE == 0x5FC9520)
    check("teardown callee", TEARDOWN_CALLEE == 0x5D509C0)
    check("finish slot", VTABLE_SLOT_FINISH == 0x300)
    check("produce slot", VTABLE_SLOT_PRODUCE == 0x318)
    check("counter offset", COUNTER_OFFSET == 0x1938)
    check("flag offset", FLAG_OFFSET == 0x17B0)
    check("pointer offset", PTR_OFFSET == 0x1930)
    check("field d40", FIELD_D40 == 0xD40)
    check("field f50", FIELD_F50 == 0xF50)
    check("field 1100", FIELD_1100 == 0x1100)
    check("global address", GLOBAL_ADDRESS == 0x64ED2D8)
    check("global relocated value", GLOBAL_VALUE == 0x5D486C0)
    check("delete size", DELETE_SIZE == 0x10)

    temp = init_temp()
    check("temp +0x08", temp.fields[0x08] == TEMP_INIT_08)
    check("temp +0x50", temp.fields[0x50] == TEMP_INIT_50)
    check("temp +0x60", temp.fields[0x60] == TEMP_INIT_60)
    check("temp flag byte zero", temp.flag_byte() == 0)
    check("temp +0x00 zero", temp.fields[0x00] == 0)
    check("temp +0xf0 zero", temp.fields[0xF0] == 0)
    check("temp gap uninitialized",
          TEMP_UNINITIALIZED == (0x88, 0xEF)
          and all(slot not in temp.fields
                  for slot in (0x88, 0xC0, 0xE8)))

    # 1. Fast path: counter non-zero, no refresh sequence,
    # exit before the virtual finish, byte0 zero skips produce.
    hooks = Hooks()
    dest = Dest(byte0=0)
    source = Source(counter=5, flag=0, ptr_field="old")
    result = refresh(dest, source, hooks)
    check("fast path returns dest", result is dest)
    check("fast path counter +1", source.counter == 6)
    check("fast path pointer untouched", source.ptr_field == "old")
    check("fast path event order",
          kinds(hooks.events) == ["enter", "exit", "virtual300"])
    check("fast path exit before finish",
          kinds(hooks.events).index("exit")
          < kinds(hooks.events).index("virtual300"))

    # 2. Fast path with byte0 set and a produce pointer:
    # virtual318 runs, then delete[] of its +0x08 pointer.
    hooks = Hooks(produce_result="heap")
    dest = Dest(byte0=1)
    source = Source(counter=2, flag=1)
    refresh(dest, source, hooks)
    check("fast path produce runs",
          "virtual318" in kinds(hooks.events))
    check("fast path delete[] after produce",
          hooks.events[-1] == ("delete_array", "heap"))

    # 3. Fast path with byte0 set but a null produce pointer:
    # no delete[].
    hooks = Hooks(produce_result=None)
    refresh(Dest(byte0=1), Source(counter=1, flag=0), hooks)
    check("fast path null produce skips delete[]",
          "delete_array" not in kinds(hooks.events))

    # 4. Slow path, flag zero: one build, pointer refresh,
    # old pointer deleted with size 0x10 on the global,
    # merge temp1 only, teardowns temp2 then temp1.
    hooks = Hooks(vtable_map={"old": GLOBAL_VALUE})
    dest = Dest(byte0=0)
    source = Source(counter=0, flag=0, ptr_field="old")
    refresh(dest, source, hooks)
    check("slow path counter +1", source.counter == 1)
    check("slow path pointer replaced", source.ptr_field == "new")
    check("slow path event order",
          kinds(hooks.events) == ["enter", "build", "refresh",
                                  "delete", "merge", "teardown",
                                  "teardown", "exit", "virtual300"])
    check("slow path one build", kinds(hooks.events).count("build") == 1)
    check("slow path delete size", ("delete", "old", 0x10)
          in hooks.events)
    check("slow path merge is d40",
          [e for e in hooks.events if e[0] == "merge"][0][2] == "d40")

    # 5. Slow path, flag set: second build and merge, same
    # teardown order, merge f50 before merge d40.
    hooks = Hooks(vtable_map={"old": GLOBAL_VALUE})
    source = Source(counter=0, flag=1, ptr_field="old")
    refresh(Dest(byte0=0), source, hooks)
    check("flag path two builds", kinds(hooks.events).count("build") == 2)
    merges = [e[2] for e in hooks.events if e[0] == "merge"]
    check("flag path merge order", merges == ["f50", "d40"])
    check("flag path counter +1", source.counter == 1)

    # 6. Slow path, old pointer with a different vtable slot:
    # the slot is called instead of a sized delete.
    hooks = Hooks(vtable_map={"old": 0x6000000})
    refresh(Dest(byte0=0),
            Source(counter=0, flag=0, ptr_field="old"), hooks)
    check("non-global vtable called",
          ("call_vtable1", "old", 0x6000000) in hooks.events)
    check("non-global vtable no delete",
          not any(e[0] == "delete" for e in hooks.events))

    # 7. Slow path, null old pointer: no disposal events.
    hooks = Hooks()
    refresh(Dest(byte0=0),
            Source(counter=0, flag=0, ptr_field=None), hooks)
    check("null old skips disposal",
          not any(e[0] in ("delete", "call_vtable1")
                  for e in hooks.events))

    # 8. A build hook that changes the counter: the refresh
    # branch is skipped literally, the increment still runs
    # exactly once, merges still run.
    holder = {}

    def bump():
        holder["source"].counter = 9

    hooks = Hooks(counter_hook=bump)
    source = Source(counter=0, flag=0, ptr_field="old")
    holder["source"] = source
    refresh(Dest(byte0=0), source, hooks)
    check("counter hook skips refresh",
          "refresh" not in kinds(hooks.events))
    check("counter hook increment once", source.counter == 10)
    check("counter hook pointer untouched",
          source.ptr_field == "old")

    # 9. Guards.
    try:
        refresh(None, Source(), Hooks())
        check("null dest raises", False)
    except ValueError:
        check("null dest raises", True)
    try:
        refresh(Dest(), None, Hooks())
        check("null source raises", False)
    except ValueError:
        check("null source raises", True)

    # 10. dispose_pointer directly: null is silent.
    hooks = Hooks()
    dispose_pointer(None, hooks)
    check("dispose null silent", hooks.events == [])

    # 10b. Null qword spellings: the destination (rdi), source
    # (rsi), +0x1930 old pointer and +0x08 produce pointer are
    # qwords, so a plain 0 (or 2**64 wrapping to it) is the same
    # null the binary tests, not only None -- as the ptr08 arm
    # already reads a plain 0. A null old/produce pointer is
    # skipped; a null destination/source is refused before any
    # hook runs.
    for null_ptr in (0, 2 ** 64):
        hooks = Hooks()
        dispose_pointer(null_ptr, hooks)
        check("dispose null qword silent", hooks.events == [])
        hooks = Hooks()
        source = Source(counter=0, flag=0, ptr_field=null_ptr)
        refresh(Dest(byte0=0), source, hooks)
        check("slow null qword old skips disposal",
              not any(e[0] in ("delete", "call_vtable1")
                      for e in hooks.events)
              and source.ptr_field == "new")
        for dest, src in ((null_ptr, Source()), (Dest(), null_ptr)):
            hooks = Hooks()
            try:
                refresh(dest, src, hooks)
                check("null qword dest/source raises", False)
            except ValueError:
                check("null qword dest/source raises",
                      hooks.events == [])
        hooks = Hooks(produce_result=null_ptr)
        refresh(Dest(byte0=1), Source(counter=1, flag=0), hooks)
        check("null qword produce skips delete[]",
              "delete_array" not in kinds(hooks.events))

    # 11. Native widths: the +0x1938 counter is a dword
    # (mov/test/add/mov %eax), the +0x17b0 flag and the
    # destination first byte are bytes (cmpb), and the
    # vtable slot compared against the relocated global is
    # a qword (cmp %rax). Values that only differ above
    # those widths must take the native arm.
    hooks = Hooks(vtable_map={"old": GLOBAL_VALUE})
    source = Source(counter=1 << 32, flag=0, ptr_field="old")
    refresh(Dest(byte0=0), source, hooks)
    check("counter 2^32 reads as dword zero (slow path)",
          "refresh" in kinds(hooks.events) and source.counter == 1)
    hooks = Hooks()
    source = Source(counter=0xFFFFFFFF, flag=0)
    refresh(Dest(byte0=0), source, hooks)
    check("counter dword increment wraps to zero",
          source.counter == 0
          and "refresh" not in kinds(hooks.events))
    hooks = Hooks(vtable_map={"old": GLOBAL_VALUE})
    source = Source(counter=0, flag=0x100, ptr_field="old")
    refresh(Dest(byte0=0), source, hooks)
    check("flag 0x100 reads as byte zero",
          kinds(hooks.events).count("build") == 1
          and [e[2] for e in hooks.events if e[0] == "merge"]
          == ["d40"])
    hooks = Hooks(produce_result="heap")
    refresh(Dest(byte0=0x100), Source(counter=1, flag=0), hooks)
    check("dest byte0 0x100 reads as byte zero",
          "virtual318" not in kinds(hooks.events))
    hooks = Hooks(vtable_map={"old": GLOBAL_VALUE + (1 << 64)})
    dispose_pointer("old", hooks)
    check("vtable slot compared at qword width",
          hooks.events == [("delete", "old", DELETE_SIZE)])

    # LSDA 0x408318. Distinguish the first temporary from the pair,
    # and keep indirect calls beyond the protected range separate.
    for failure, cleanups, count in (
            ("d40", [1], 0), ("f50", [2, 1], 0),
            ("refresh", [2, 1], 0), ("merge-f50", [2, 1], 1),
            ("merge-d40", [2, 1], 1), ("indirect", [], 0)):
        temps, destroyed = [], []
        error = RuntimeError(failure)

        class Interrupted(Hooks):
            def build(self, field, temp, lock):
                temps.append(temp)
                if field == failure:
                    raise error

            def refresh(self, field):
                if failure == "refresh":
                    raise error
                return "next"

            def merge(self, field, temp):
                if failure == "merge-" + field:
                    raise error

            def teardown(self, temp):
                destroyed.append(next((i for i, t in enumerate(temps, 1) if t is temp), None))

            def call_vtable1(self, ptr, value):
                raise error

        hooks = Interrupted({"old": GLOBAL_VALUE + 1} if failure == "indirect" else {})
        source = Source(counter=0, flag=1, ptr_field="old")
        try:
            refresh(Dest(), source, hooks)
        except RuntimeError as exc:
            check(failure + " original error", exc is error)
        else:
            raise AssertionError("missing exception for " + failure)
        check(failure + " teardown order", destroyed == cleanups)
        check(failure + " counter", source.counter == count)
        check(failure + " exit", [e for e in hooks.events if e[0] == "exit"] ==
              ([("exit", EXIT_CALLEE, source.lock)] if cleanups else []))
        check(failure + " no finish", "virtual300" not in kinds(hooks.events))

    class ThrowingHooks(Hooks):
        def __init__(self, fail):
            super().__init__(vtable_map={"old": GLOBAL_VALUE})
            self.fail = fail

        def build(self, field, temp, lock):
            super().build(field, temp, lock)
            if self.fail == "build":
                raise RuntimeError("build failed")

        def merge(self, field, temp):
            super().merge(field, temp)
            if self.fail == "merge":
                raise RuntimeError("merge failed")

    for fail, want, counter, ptr in (
            ("build", ["enter", "build", "teardown", "exit"], 0, "old"),
            ("merge", ["enter", "build", "refresh", "delete",
                       "merge", "teardown", "teardown",
                       "exit"], 1, "new")):
        hooks = ThrowingHooks(fail)
        source = Source(counter=0, flag=0, ptr_field="old")
        try:
            refresh(Dest(byte0=0), source, hooks)
            check("throwing %s propagates" % fail, False)
        except RuntimeError:
            check("throwing %s propagates" % fail, True)
        check("throwing %s cleanup order" % fail,
              kinds(hooks.events) == want)
        check("throwing %s state" % fail,
              source.counter == counter
              and source.ptr_field == ptr)

    # The protected +0x318 call can throw after +0x300 has written
    # destination +8. Normal completion reads a different stack slot.
    for stage in ("finish", "produce", "success"):
        for pointer in (None, 0, "array"):
            error = RuntimeError(stage)

            class Finish(Hooks):
                def virtual300(self, dest, source, zero):
                    super().virtual300(dest, source, zero)
                    dest.ptr08 = pointer
                    if stage == "finish":
                        raise error

                def virtual318(self, source):
                    if stage == "produce":
                        raise error
                    return "stack"

            hooks = Finish()
            dest = Dest(1)
            try:
                refresh(dest, Source(counter=1), hooks)
            except RuntimeError as exc:
                check("finish exception", exc is error and stage != "success")
            else:
                check("normal finish", stage == "success")
            expected = ["stack"] if stage == "success" else (
                [pointer] if stage == "produce" and pointer == "array" else [])
            check("finish array source", [e[1] for e in hooks.events
                                          if e[0] == "delete_array"] == expected)
            check("exit already ran", kinds(hooks.events).count("exit") == 1)

    # BaseException unwinds take the same LSDA pads: build
    # failure tears both temporaries down and exits the lock;
    # the +0x318 pad releases the destination array.
    for failure in (KeyboardInterrupt(), SystemExit(3)):
        temps, destroyed = [], []

        class BaseInterrupted(Hooks):
            def build(self, field, temp, lock):
                temps.append(temp)
                if field == "f50":
                    raise failure

            def teardown(self, temp):
                destroyed.append(next(
                    (i for i, t in enumerate(temps, 1)
                     if t is temp), None))

        hooks = BaseInterrupted()
        source = Source(counter=0, flag=1, ptr_field="old")
        try:
            refresh(Dest(), source, hooks)
            check("base build failure propagates", False)
        except BaseException as caught:
            check("base build failure propagates",
                  caught is failure)
        check("base build teardown order", destroyed == [2, 1])
        check("base build counter", source.counter == 0)
        check("base build exit",
              [e for e in hooks.events if e[0] == "exit"]
              == [("exit", EXIT_CALLEE, source.lock)])
        check("base build no finish",
              "virtual300" not in kinds(hooks.events))

        class BaseFinish(Hooks):
            def virtual300(self, dest, source, zero):
                super().virtual300(dest, source, zero)
                dest.ptr08 = "array"

            def virtual318(self, source):
                raise failure

        hooks = BaseFinish()
        try:
            refresh(Dest(1), Source(counter=1), hooks)
            check("base finish failure propagates", False)
        except BaseException as caught:
            check("base finish failure propagates",
                  caught is failure)
        check("base finish array released",
              [e[1] for e in hooks.events
               if e[0] == "delete_array"] == ["array"])
        check("base finish exit already ran",
              kinds(hooks.events).count("exit") == 1)

    def replace_lock():
        source.lock = "new"

    hooks = Hooks(counter_hook=replace_lock)
    source = Source(flag=1, lock="original")
    refresh(Dest(), source, hooks)
    check("preserve R12 across both builds",
          ("exit", EXIT_CALLEE, "original") in hooks.events)
    # Exact spellings: bool/float counter, flag and dest byte
    # refuse instead of aliasing the dword/byte fields, a bool
    # vtable slot is not the relocated global's qword, and a
    # duck-typed dest/source is not the modelled object. The
    # flag stays unread on the counter fast path.
    for make in (lambda: refresh(Dest(), Source(counter=True), Hooks()),
                 lambda: refresh(Dest(), Source(counter=1.0), Hooks()),
                 lambda: refresh(Dest(), Source(counter=0, flag=True), Hooks()),
                 lambda: refresh(Dest(byte0=True), Source(counter=1), Hooks()),
                 lambda: dispose_pointer("old", Hooks(vtable_map={"old": True})),
                 lambda: refresh(object(), Source(counter=1), Hooks()),
                 lambda: refresh(Dest(), object(), Hooks())):
        try:
            make()
        except ValueError:
            continue
        raise AssertionError("malformed refresh spelling accepted")
    hooks = Hooks()
    source = Source(counter=1, flag="unread")
    refresh(Dest(), source, hooks)
    check("flag unread on fast path", source.counter == 2)
    check_refresh_tables()
    print("%d checks pass" % len(CHECKS))


def check_refresh_tables():
    import hashlib
    import struct
    from freeze_snapshot_115 import TARGET, SHA256, read_va

    data = TARGET.read_bytes()
    check("node #115", hashlib.sha256(data).hexdigest() == SHA256)
    for fde, start, size, table in (
            (0x13d990c, 0x5d50a70, 0x355, 0x408318),
            (0x13d995c, 0x5d50a06, 0x66, 0x408336)):
        pc, length, aug, lsda = struct.unpack("<iIBi", read_va(data, fde + 8, 13))
        check("frame and table", (fde+8+pc, length, aug, fde+17+lsda) ==
              (start, size, 4, table))
    for va, expected in (
            (0x408318, "ffff011a 38050000 63060000 7806b10600 e80205bd0600 ce04c401c90600"),
            (0x408336, "ffff0108 24050000 57050000"),
            (0x5d50a7c, "4c8da600070000 55 4889fd"),
            (0x5d50ae2, "4889e7 4889de ff9018030000 488b7c2408"),
            (0x5d50da1, "f30f1efa 4889c3 e959fcffff"),
            (0x5d50a06, "488b7d08 4885ff 7405 e8ac036a00")):
        raw = bytes.fromhex(expected)
        check(hex(va), read_va(data, va, len(raw)) == raw)


if __name__ == "__main__":
    main()
