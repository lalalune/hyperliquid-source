"""Tests for tools/basic_stats_factory_115.py.

Run directly (pytest is not installed on this VM):
    python3 tests/test_basic_stats_factory_115.py

End-to-end coverage: create-by-name dispatch, the once-only
registration, the StatisticsImpl layout the ctor builds, the
creator's slot install / delete-old behaviour, the counted_ptr
lifecycle, the PatternEntry matcher (including the sub-pattern
token modes), and the shard-bit rule. Corruption controls check
that a tampered name, flag or prefix length changes the outcome
the way the binary's checks would.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from basic_stats_factory_115 import (  # noqa: E402
    COUNTED_IMPL_VPTR, FACTORY_ENTRY_VPTR, MANAGER, CREATOR,
    OPTIONS_RECORD_OPAQUE, PATTERN_ENTRY_VPTR, SHARD_SIZE,
    STATISTICS_IMPL_VPTR, CountedPtr, FactoryEntry, ObjectLibrary,
    PatternEntry, StatisticsImpl, _Slot, create_by_name,
    register_builtin_statistics, reset_for_tests, shard_bits_for,
    shard_block_size, submatch,
)
import basic_stats_factory_115 as tool

FAILURES = []


def check(label, cond, detail=""):
    if cond:
        print("ok - %s" % label)
    else:
        print("FAIL - %s %s" % (label, detail))
        FAILURES.append(label)


def main():
    # --- shard-bit rule (0x60716d0, default 0x607187c) ---
    for hw, bits in ((1, 3), (8, 3), (9, 4), (16, 4), (17, 5),
                     (32, 5), (33, 6), (64, 6), (65, 7)):
        check("shard bits hw=%d -> %d" % (hw, bits),
              shard_bits_for(hw) == bits)
    check("shard block 8 shards", shard_block_size(3) == 8 * SHARD_SIZE + 0x40,
          hex(shard_block_size(3)))
    # 0x60716fc..0x6071713 compares 32-bit %eax as signed int32.
    check("shard bits 0x80000000 -> 3 (signed <= 8)", shard_bits_for(0x80000000) == 3)
    check("shard bits 0xffffffff -> 3 (signed <= 8)", shard_bits_for(0xFFFFFFFF) == 3)
    check("shard bits 1<<62 wraps low32=0 -> 3", shard_bits_for(1 << 62) == 3)
    check("shard bits 0x40000000 -> 30", shard_bits_for(0x40000000) == 30)
    for bad_hw in (0x40000001, 0x7FFFFFFF):
        try:
            shard_bits_for(bad_hw)
            check("shard bits non-terminating %#x raises" % bad_hw, False, "no raise")
        except ValueError:
            check("shard bits non-terminating %#x raises" % bad_hw, True)

    # --- StatisticsImpl layout (ctor 0x6071a00) ---
    obj = StatisticsImpl(hardware_concurrency=4)
    check("ctor vptr", obj.vptr == STATISTICS_IMPL_VPTR, hex(obj.vptr))
    check("ctor size 0x70", obj.size == 0x70)
    check("ctor flags byte 3", obj.flags_byte == 3)
    check("ctor name empty", obj.name == "")
    check("ctor 8 shards hw=4", obj.shard_count == 8)
    check("ctor shard block size",
          obj.shard_block_size == 8 * SHARD_SIZE + 0x40)
    check("ctor options record", obj.options_records == [
        ("StatisticsOptions", "", OPTIONS_RECORD_OPAQUE)],
        repr(obj.options_records))
    check("ctor mutex unlocked", obj.mutex_locked is False)
    check("ctor shared slot empty", obj.shared_slot is None)

    # --- counted_ptr lifecycle (vtables 0x64d2ec8 / 0x64d2f00) ---
    obj2 = StatisticsImpl()
    cp = CountedPtr(obj2, COUNTED_IMPL_VPTR)
    check("counted vptr", cp.vptr == COUNTED_IMPL_VPTR)
    check("counted use 1 weak 1", cp.use_count == 1 and cp.weak_count == 1)
    cp.release()
    check("release disposes object", obj2.destroyed is True)
    check("release destroys control", cp.destroyed is True)
    check("release clears object", cp.obj is None)

    # --- PatternEntry matcher (0x61f8670 / 0x61f8430 / 0x61f8280) ---
    pattern = PatternEntry("BasicStatistics")
    check("pattern vptr", pattern.vptr == PATTERN_ENTRY_VPTR)
    check("pattern flag 1", pattern.flag == 1)
    check("pattern offset 0", pattern.offset == 0)
    check("pattern matches exact", pattern.matches("BasicStatistics"))
    for bad in ("", "BasicStatistic", "BasicStatisticsX",
                "basicstatistics", "Statistics", "Basic Statistics"):
        check("pattern rejects %r" % bad, not pattern.matches(bad))
    check("pattern entry name", pattern.entry_name() == "BasicStatistics")
    # Corruption controls: the flag gates the exact-name path only
    # when sub-patterns exist (0x61f8550); with an empty sub-pattern
    # vector the binary matches exactly regardless of the flag
    # (0x61f8580), and the stored length must equal the query length.
    check("pattern flag 0 still matches when no sub-patterns",
          PatternEntry("BasicStatistics", flag=0).matches("BasicStatistics"))
    flagged = PatternEntry("node", flag=0, sub_patterns=[(3, "")])
    check("pattern flag 0 rejects bare name with sub-patterns",
          not flagged.matches("node"))
    check("pattern flag 0 still matches prefix+token",
          flagged.matches("node42"))
    # The +0x48 flag is one byte (cmpb $0 at 0x61f8550): wide
    # spellings wrap at byte width, in the constructor and when
    # the slot is mutated after construction.
    check("pattern flag 256 reads as zero byte",
          not PatternEntry("node", flag=256,
                           sub_patterns=[(3, "")]).matches("node"))
    check("pattern flag 257 reads as one",
          PatternEntry("node", flag=257,
                       sub_patterns=[(3, "")]).matches("node"))
    wide = PatternEntry("node", flag=1, sub_patterns=[(3, "")])
    wide.flag = 512
    check("pattern mutated wide flag reads as zero byte",
          not wide.matches("node"))
    check("pattern flag 256 still matches prefix+token",
          PatternEntry("node", flag=256,
                       sub_patterns=[(3, "")]).matches("node42"))
    tampered = PatternEntry("BasicStatistics")
    tampered.name_length = 14
    check("pattern short length rejects",
          not tampered.matches("BasicStatistics"))

    # Sub-pattern token modes (0x61f8280): mode 2 matches the
    # record text literally; modes 3/4 validate the token
    # before the record text found at or after pos + 1 (an
    # empty record text finds at pos + 1) and return the
    # position just after the record text.
    check("submatch mode2 exact", submatch(2, "v1", "v1", 0) == 2)
    check("submatch mode2 rejects", submatch(2, "v1", "v2", 0) == -1)
    check("submatch mode2 leaves rest", submatch(2, "v1", "v1x", 0) == 2)
    check("submatch mode3 int", submatch(3, "", "42", 0) == 1)
    check("submatch mode3 separator", submatch(3, "-", "5-", 0) == 2)
    check("submatch mode3 negative token needs separator",
          submatch(3, "", "-7", 0) == -1)
    check("submatch mode3 rejects", submatch(3, "", "x", 0) == -1)
    check("submatch mode4 float", submatch(4, "", "1.5", 0) == 1)
    check("submatch mode4 int ok", submatch(4, "", "12", 0) == 1)
    check("submatch mode4 rejects", submatch(4, "", ".", 0) == -1)
    check("submatch mode4 double dot",
          submatch(4, "", "1.2.3", 0) == 1)
    # Prefix-plus-token pattern: "node" + integer token. The bare
    # name still matches when the flag is set (0x61f8550: the exact
    # name is accepted without consulting the sub-patterns).
    prefixed = PatternEntry("node", sub_patterns=[(3, "")])
    check("prefix+int matches", prefixed.matches("node42"))
    check("prefix+int rejects text", not prefixed.matches("nodeX"))
    check("prefix+int matches bare name (flag set)",
          prefixed.matches("node"))
    check("prefix+int rejects trailing",
          not prefixed.matches("node42x"))
    # Multi-record patterns (0x61f8430 loop): each record is
    # matched with the previous record's mode (initially 2),
    # and the final token is validated by the last record's
    # mode in the tail (0x61f8598).
    check("multi literal+int tail",
          PatternEntry("node", sub_patterns=[(2, "v"), (3, "")])
          .matches("nodev42"))
    check("multi separator+int tail",
          PatternEntry("node", sub_patterns=[(3, "-"), (3, "x")])
          .matches("node-5x9"))
    check("multi two literals",
          PatternEntry("node", sub_patterns=[(2, "ab"), (2, "cd")])
          .matches("nodeabcd"))
    check("multi int tail needs token",
          not PatternEntry("node", sub_patterns=[(3, "5")])
          .matches("node5"))
    check("multi mode0 tail unchecked",
          PatternEntry("node", sub_patterns=[(0, "x")])
          .matches("nodexzz"))
    # Helper 0x61f84b4: pattern_len must equal the pattern length
    # exactly; a prefix_len longer than the pattern never matches,
    # even when the bytes at the prefix position would parse.
    check("prefix_len longer than pattern never matches",
          not PatternEntry("x", extra_patterns=[("node", 6)],
                           sub_patterns=[(3, "")]).matches("node421"))
    stretched = PatternEntry("node", sub_patterns=[(3, "")])
    stretched.name_length = 6
    check("stretched name_length never matches",
          not stretched.matches("node421"))
    check("equal prefix_len still matches",
          PatternEntry("x", extra_patterns=[("node", 4)],
                       sub_patterns=[(3, "")]).matches("node42"))

    # --- FactoryEntry create / delete-old (0x6071ba0) ---
    reset_for_tests()
    entry = FactoryEntry(PatternEntry("BasicStatistics"))
    check("factory vptr", entry.vptr == FACTORY_ENTRY_VPTR)
    check("factory manager", entry.manager == MANAGER)
    check("factory creator", entry.creator == CREATOR)
    check("factory functor slots zero", entry.functor_slots_zero is True)
    slot = _Slot()
    first = entry.create(slot)
    check("creator installs object", slot.get() is first)
    check("creator object alive", first.destroyed is False)
    second = entry.create(slot)
    check("creator replaces object", slot.get() is second)
    check("creator deletes old occupant", first.destroyed is True)
    check("creator new object alive", second.destroyed is False)
    entry.destroy()
    check("factory destroy clears pattern", entry.pattern is None)

    # --- ObjectLibrary register / lookup (0x6075bc0, 0x5fd1da0) ---
    lib = ObjectLibrary()
    check("library default name", lib.name == "default")
    lib.register("Statistics", FactoryEntry(PatternEntry("BasicStatistics")))
    lib.register("Statistics", FactoryEntry(PatternEntry("Other")))
    check("library two factories",
          len(lib.factories_for("Statistics")) == 2)
    check("library unknown key empty",
          lib.factories_for("Nope") == [])
    check("library unlocked after register", lib.locked is False)

    # --- create-by-name end to end (host 0x6077820) ---
    reset_for_tests()
    status, cp = create_by_name("")
    check("create empty ok", status == "ok" and cp is not None)
    check("create empty object", cp.obj is not None
          and cp.obj.vptr == STATISTICS_IMPL_VPTR)
    check("create empty counted vptr", cp.vptr == COUNTED_IMPL_VPTR)
    check("create empty use 1", cp.use_count == 1 and cp.weak_count == 1)
    check("create empty shards", cp.obj.shard_count == 8)
    check("create empty options record",
          cp.obj.options_records[0][0] == "StatisticsOptions")
    status, cp2 = create_by_name("BasicStatistics")
    check("create BasicStatistics ok", status == "ok" and cp2 is not None)
    check("create BasicStatistics fresh object", cp2.obj is not cp.obj)
    # Once-only: the second call must not re-register.
    reset_for_tests()
    create_by_name("BasicStatistics")
    lib2 = None
    from basic_stats_factory_115 import _default_library
    lib2 = _default_library.get()
    check("once-init one factory",
          len(lib2.factories_for("Statistics")) == 1)
    create_by_name("BasicStatistics")
    check("once-init still one factory",
          len(lib2.factories_for("Statistics")) == 1)
    # Registry path: a name the registered pattern does not match.
    status, cp3 = create_by_name("SomethingElse")
    check("create unknown not_found",
          status == "not_found" and cp3 is None)
    # Full lifecycle: create, release, object destroyed.
    reset_for_tests()
    status, cp4 = create_by_name("BasicStatistics")
    victim = cp4.obj
    cp4.release()
    check("lifecycle release destroys object", victim.destroyed is True)

    # Native-width exactness.
    for make in (lambda: shard_bits_for(True),
                 lambda: shard_bits_for(1.0),
                 lambda: shard_block_size(-1),
                 lambda: submatch(True, "", "3", 0),
                 lambda: PatternEntry(b"BasicStatistics"),
                 lambda: create_by_name(b"BasicStatistics")):
        try:
            make()
        except ValueError:
            check("non-exact spelling refused", True)
        else:
            check("non-exact spelling refused", False)
    check("submatch unicode digit does not match",
          submatch(3, "", "٣", 0) == -1)
    try:
        shard_bits_for(-1)
    except ValueError:
        check("negative concurrency refused", True)
    else:
        check("negative concurrency refused", False)

    # Corrupt weak count refuses before dispose/destroy.
    for bad_weak in (-1, 1 << 31, 0):
        victim = StatisticsImpl(hardware_concurrency=1)
        cp_bad = CountedPtr(victim, COUNTED_IMPL_VPTR)
        cp_bad.weak_count = bad_weak
        try:
            cp_bad.release()
        except ValueError:
            check("non-positive weak count refused untouched",
                  cp_bad.use_count == 1 and not cp_bad.disposed
                  and not cp_bad.destroyed and not victim.destroyed)
        else:
            check("non-positive weak count refused untouched", False)

    # 0x6070f58 (1, 1) arm: 0x6071008 zeroes both counts before the
    # dispose call at 0x6071010.
    seen = []

    class _Watch(CountedPtr):
        def dispose(self):
            seen.append((self.use_count, self.weak_count))
            super().dispose()

    watched = _Watch(StatisticsImpl(hardware_concurrency=1),
                     COUNTED_IMPL_VPTR)
    watched.release()
    check("(1, 1) release zeroes counts before dispose",
          seen == [(0, 0)] and watched.destroyed, seen)
    # A remaining weak reference keeps the control block alive.
    weak_held = CountedPtr(StatisticsImpl(hardware_concurrency=1),
                           COUNTED_IMPL_VPTR)
    weak_held.weak_count = 2
    weak_held.release()
    check("weak reference keeps the control block",
          weak_held.disposed and not weak_held.destroyed
          and (weak_held.use_count, weak_held.weak_count) == (0, 1))
    # Destructor 0x6070f3a..0x6070f7a releases the +0x30 control.
    for uses, left in ((1, 0), (2, 1)):
        owner = StatisticsImpl(hardware_concurrency=1)
        held = CountedPtr(StatisticsImpl(hardware_concurrency=1),
                          COUNTED_IMPL_VPTR)
        held.use_count = uses
        owner.shared_slot = held
        owner.destroy()
        check("dtor releases the shared slot at use %d" % uses,
              held.use_count == left and held.destroyed is (left == 0)
              and owner.shared_slot is None)
    # 0x61f8469 add %rdx,%rax wraps offset + prefix length mod 2**64.
    wrapped = PatternEntry("CTR", offset=(1 << 64) - 1,
                           sub_patterns=((2, "://test"),))
    check("prefix offset sum wraps at qword width",
          wrapped.matches("CTR://test") is True)

    # Missing/malformed slots refuse cleanly instead of crashing raw.
    tampered = PatternEntry("BasicStatistics")
    del tampered.extra_patterns
    try:
        tampered.matches("Nope")
    except ValueError:
        check("deleted extra-pattern slot refused", True)
    else:
        check("deleted extra-pattern slot refused", False)
    tampered = PatternEntry("BasicStatistics")
    tampered.extra_patterns = [5]
    try:
        tampered.matches("Nope")
    except ValueError:
        check("malformed extra-pattern entry refused", True)
    else:
        check("malformed extra-pattern entry refused", False)
    try:
        CountedPtr(5, COUNTED_IMPL_VPTR)
    except ValueError:
        check("duck managed object refused", True)
    else:
        check("duck managed object refused", False)
    reset_for_tests()
    register_builtin_statistics()
    from basic_stats_factory_115 import _default_library as _dl
    _dl.get().factories_for("Statistics")[0].destroy()
    try:
        create_by_name("SomethingElse")
    except ValueError:
        check("destroyed factory refused", True)
    else:
        check("destroyed factory refused", False)
    # Pinned constants 0045: SHARD_SIZE=0 shrank the shard
    # block to its head; a rebound vptr/size/manager/
    # creator/opaque field spelled that object, functor or
    # options record another identity.
    _saved_0045 = {name: getattr(tool, name) for name in (
        'SHARD_SIZE', 'SHARD_BLOCK_HEAD', 'STATISTICS_IMPL_VPTR',
        'STATISTICS_IMPL_SIZE', 'OPTIONS_RECORD_OPAQUE',
        'PATTERN_ENTRY_VPTR', 'FACTORY_ENTRY_VPTR', 'MANAGER',
        'CREATOR', 'COUNTED_IMPL_VPTR')}
    try:
        for _field, _call in (
                ('SHARD_SIZE', lambda: shard_block_size(3)),
                ('SHARD_BLOCK_HEAD', lambda: shard_block_size(3)),
                ('STATISTICS_IMPL_VPTR', lambda: StatisticsImpl()),
                ('STATISTICS_IMPL_SIZE', lambda: StatisticsImpl()),
                ('OPTIONS_RECORD_OPAQUE', lambda: StatisticsImpl()),
                ('PATTERN_ENTRY_VPTR',
                 lambda: PatternEntry("BasicStatistics")),
                ('FACTORY_ENTRY_VPTR', lambda: FactoryEntry(
                    PatternEntry("BasicStatistics"))),
                ('MANAGER', lambda: FactoryEntry(
                    PatternEntry("BasicStatistics"))),
                ('CREATOR', lambda: FactoryEntry(
                    PatternEntry("BasicStatistics"))),
                ('COUNTED_IMPL_VPTR', lambda: create_by_name(""))):
            setattr(tool, _field, 0)
            try:
                _call()
                check("tampered %s refused 0045" % _field, False)
            except ValueError as _exc:
                check("tampered %s refused 0045" % _field,
                      "not the pinned value" in str(_exc))
            finally:
                setattr(tool, _field, _saved_0045[_field])
    finally:
        for _name, _value in _saved_0045.items():
            setattr(tool, _name, _value)
    check("intact shard block 0045",
          shard_block_size(3) == 8 * SHARD_SIZE + 0x40)
    _status, _counted = create_by_name("")
    check("intact counted vptr 0045",
          _status == "ok" and _counted.vptr == COUNTED_IMPL_VPTR
          and _counted.obj.vptr == STATISTICS_IMPL_VPTR)
    reset_for_tests()

    print()
    if FAILURES:
        print("FAILED: %d (%s)" % (len(FAILURES), ", ".join(FAILURES)))
        return 1
    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
