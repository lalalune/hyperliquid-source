"""Model tests for tools/stats_ticker_map_115.py
(RE-001-stats-ticker-map-115).

Run directly (pytest is not installed on this VM):
    python3 tests/test_stats_ticker_map_115.py
Exit 0 with "<n> checks passed", else exit 1.

The shard sums use the 0x6070430 contract from #3362
(sum over 2**shard_bits shards of the u64 at
shard_base + shard*0xce40 + ticker*8); the vtable claims
are checked against the packet's vtables.tsv, which
verify.py re-derives from relocations.txt.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import stats_ticker_map_115 as model

PACKET = ROOT / "research" / "work-items" / "RE-001-stats-ticker-map-115"

CHECKS = [0]


def check(cond, label):
    CHECKS[0] += 1
    if not cond:
        print("FAIL: " + label)
        sys.exit(1)


def main():
    # --- ticker_sum (0x6070430 contract, from #3362) ---
    shards = [{1: 10, 2: 5}, {1: 3, 2: 7}, {1: 0, 2: 0}, {2: 1}]
    check(model.ticker_sum(shards, 2, 1) == 13, "shard sum ticker 1")
    check(model.ticker_sum(shards, 2, 2) == 13, "shard sum ticker 2")
    check(model.ticker_sum(shards, 2, 99) == 0, "missing ticker sums to 0")
    check(model.ticker_sum(shards, 0, 1) == 10, "shard_bits 0 reads shard 0")
    check(model.ticker_sum([{1: 0xFFFFFFFFFFFFFFFF}, {1: 1}], 1, 1) == 0,
          "u64 wrap on shard sum")
    # 0x6076131 `mov (%rbx),%esi` and 0x6070434 `mov %esi,%esi` read
    # ticker ids as uint32_t.
    check(model.ticker_sum(shards, 2, (1 << 32) + 1) == 13,
          "ticker id masked to u32")

    # --- fill_ticker_map (0x6076030) ---
    # use numeric ids via a remapped list: the model takes
    # (ticker_id, name); build from the shards above.
    tickers = [(1, "rocksdb.bytes.read"), (2, "rocksdb.bytes.written")]
    out = {}
    trace = []
    check(model.fill_ticker_map(out, tickers, shards, 2, trace) is True,
          "fill returns True")
    check(out == {"rocksdb.bytes.read": 13,
                  "rocksdb.bytes.written": 13}, "fill contents")
    check(trace == ["lock:+0x38", "unlock:+0x38"], "lock/unlock trace")
    check(model.ticker_map_items(out) == [
        ("rocksdb.bytes.read", 13), ("rocksdb.bytes.written", 13)],
        "map iteration is key-sorted")

    # Old contents are cleared first.
    out = {"stale.key": 999, "rocksdb.bytes.read": 1}
    check(model.fill_ticker_map(out, tickers, shards, 2) is True,
          "refill returns True")
    check(out == {"rocksdb.bytes.read": 13,
                  "rocksdb.bytes.written": 13}, "old contents cleared")

    # Empty ticker vector: cleared map, still True.
    out = {"x": 1}
    check(model.fill_ticker_map(out, [], shards, 2) is True,
          "empty vector returns True")
    check(out == {}, "empty vector clears the map")

    # Null map: False, no lock, no clear.
    trace = []
    check(model.fill_ticker_map(None, tickers, shards, 2, trace) is False,
          "null map returns False")
    check(trace == [], "null map takes no lock")

    # Duplicate names: last occurrence wins (the tree search
    # finds the existing node and overwrites node+0x40).
    dupes = [(1, "same.name"), (2, "same.name")]
    out = {}
    check(model.fill_ticker_map(out, dupes, shards, 2) is True,
          "duplicate fill returns True")
    check(out == {"same.name": 13}, "last duplicate wins")

    # 0x607615f calls strlen@plt on the ticker name pointer, so embedded
    # NUL truncates keys and collides matching prefixes (last wins).
    out = {}
    check(model.fill_ticker_map(
        out,
        [((1 << 32) + 1, "rocksdb.a\x00first"),
         (2, "rocksdb.a\x00second"),
         (1, "\x00hidden")],
        [{1: 10, 2: 25}], 0) is True,
        "NUL-truncated names fill")
    check(out == {"rocksdb.a": 25, "": 10},
          "strlen NUL truncation and u32 ticker id in fill")

    # Null name: logic_error with the binary's message, and
    # the mutex is unlocked on the exception path.
    out = {"keep": 1}
    trace = []
    try:
        model.fill_ticker_map(out, [(1, None)], shards, 2, trace)
        check(False, "null name must raise")
    except model.LogicError as exc:
        check(str(exc) == model.LOGIC_ERROR_MESSAGE,
              "logic_error message is the binary's")
    check(trace == ["lock:+0x38", "unlock:+0x38 (exception path)"],
          "exception path unlocks")

    # Long names (>15 chars) take the heap path; the filled
    # map is identical either way (SSO is an implementation
    # detail, not a semantic difference).
    long_name = "rocksdb.db.get.micros.p50"  # 25 chars
    out = {}
    check(model.fill_ticker_map(out, [(1, long_name)], shards, 2) is True,
          "long name fills")
    check(out == {long_name: 13}, "long name contents")

    # Native-width exactness: bool/float shard_bits, ticker and
    # count spellings refuse; a refused fill leaves the map intact.
    for make in (lambda: model.ticker_sum(shards, True, 1),
                 lambda: model.ticker_sum(shards, 2, True),
                 lambda: model.ticker_sum([{1: 1.0}], 0, 1)):
        try:
            make()
            check(False, "malformed ticker spelling accepted")
        except ValueError:
            check(True, "malformed ticker spelling refused")
    out = {"keep": 1}
    try:
        model.fill_ticker_map(out, [(True, "x")], shards, 2)
        check(False, "bool ticker id accepted")
    except ValueError:
        check(out == {"keep": 1}, "refused fill leaves map intact")

    # --- DB-family vtables (slot 0x2d0 -> rebuild) ---
    tables = {}
    for line in (PACKET / "vtables.tsv").read_text().splitlines()[1:]:
        if not line.strip():
            continue
        slot, dbimpl, readonly, compacted, secondary = line.split("\t")
        tables[int(slot, 16)] = {
            "DBImpl": int(dbimpl, 16),
            "DBImplReadOnly": int(readonly, 16),
            "CompactedDBImpl": int(compacted, 16),
            "DBImplSecondary": int(secondary, 16),
        }
    check(len(tables) == model.DB_VTABLE_SLOTS, "151 vtable slots")
    per_class = {name: {slot: tables[slot][name] for slot in tables}
                 for name in model.DB_VTABLES}
    for name in model.DB_VTABLES:
        check(model.rebuild_slot_target(per_class[name]) == model.REBUILD,
              "rebuild slot for " + name)
    identical = sum(
        1 for slot in tables
        if len({tables[slot][n] for n in model.DB_VTABLES}) == 1)
    check(identical == 121, "121 slots identical in all four vtables")
    for name, overrides in model.DB_OVERRIDES.items():
        got = {slot: tables[slot][name] for slot in tables
               if tables[slot][name] != tables[slot]["DBImpl"]}
        check(got == overrides, "override map for " + name)
        check(model.override_slots(name) == sorted(overrides),
              "override slot list for " + name)
    check(len(model.DB_OVERRIDES["DBImplReadOnly"]) == 22,
          "DBImplReadOnly overrides 22 slots")
    check(len(model.DB_OVERRIDES["CompactedDBImpl"]) == 20,
          "CompactedDBImpl overrides 20 slots")
    check(len(model.DB_OVERRIDES["DBImplSecondary"]) == 27,
          "DBImplSecondary overrides 27 slots")
    check(model.REBUILD_SLOT not in
          {s for o in model.DB_OVERRIDES.values() for s in o},
          "no subclass overrides the rebuild slot")

    # Dict keys are native slots too: bool/float shard keys must
    # not alias ticker 1, an oversized shard_bits refuses with
    # ValueError (not IndexError), and a float slot key must not
    # alias the rebuild slot.
    for make in (lambda: model.ticker_sum([{True: 7}], 0, 1),
                 lambda: model.ticker_sum([{1.0: 7}], 0, 1),
                 lambda: model.ticker_sum([{1: 1}], 5, 1),
                 lambda: model.rebuild_slot_target({720.0: 1})):
        try:
            make()
        except ValueError:
            check(True, "exact-key refusal")
        else:
            check(False, "exact-key refusal")

    # A huge shard_bits spelling refuses from the list length
    # alone, without materialising 1 << shard_bits first.
    try:
        # Low six bits all set: %cl selects a shift of 63.
        model.ticker_sum([{1: 1}], 10 ** 9 | 63, 1)
    except ValueError:
        check(True, "huge shard_bits refusal")
    else:
        check(False, "huge shard_bits refusal")
    check(model.ticker_sum([{1: 3}, {1: 4}], 1, 1) == 7,
          "genuine shard_bits still sums")

    # 0x607046e `mov 0x68(%rdi),%ecx` reads shard_bits as a dword and
    # 0x6070471 `shl %cl,%rax` masks the 64-bit shift count mod 64.
    two = [{1: 3}, {1: 4}]
    check(model.ticker_sum(two, 64, 1) == 3,
          "shard_bits 64 shifts by 0: one shard")
    check(model.ticker_sum(two, 65, 1) == 7,
          "shard_bits 65 shifts by 1: two shards")
    check(model.ticker_sum(two, 1 << 32, 1) == 3,
          "shard_bits loaded at dword width")
    try:
        model.ticker_sum(two, 63, 1)
    except ValueError:
        check(True, "shift 63 exceeds the shard list")
    else:
        check(False, "shift 63 exceeds the shard list")


    # Exact records/containers: two shard keys masking to one
    # slot double-counted it, a dict-subclass map/vector/trace
    # could spell the fill, and non-string names/keys or
    # bool counts spelled map entries.  Other tickers' counts
    # and a null map's inputs stay unread.
    check(model.ticker_sum([{1: 3, 2: True}], 0, 1) == 3,
          "other ticker count unread")
    check(model.fill_ticker_map(None, "junk", "junk", "junk",
                                "junk") is False,
          "null map inputs unread")
    class LyingDict(dict):
        pass
    class Name(str):
        pass
    out = {"keep": 1}
    for make in (
            lambda: model.ticker_sum([{1: 3, 1 + (1 << 32): 4}], 0, 1),
            lambda: model.ticker_sum([{1: 3, 1 + (1 << 64): 4}], 0, 1),
            lambda: model.ticker_sum([{-1: 3, 0xFFFFFFFF: 4}], 0, 0xFFFFFFFF),
            lambda: model.ticker_sum([{-1: 3, (1 << 64) - 1: 4}],
                                     0, (1 << 64) - 1),
            lambda: model.ticker_sum(([{1: 3}],), 0, 1),
            lambda: model.ticker_sum([LyingDict({1: 3})], 0, 1),
            lambda: model.fill_ticker_map(LyingDict(), [], shards, 2),
            lambda: model.fill_ticker_map(out, ((1, "x"),), shards, 2),
            lambda: model.fill_ticker_map(out, [[1, "x"]], shards, 2),
            lambda: model.fill_ticker_map(out, [(1, 42)], shards, 2),
            lambda: model.fill_ticker_map(out, [(1, Name("x"))],
                                          shards, 2),
            lambda: model.fill_ticker_map(out, [], shards, 2, ()),
            lambda: model.ticker_map_items(LyingDict({"x": 1})),
            lambda: model.ticker_map_items({Name("x"): 1}),
            lambda: model.ticker_map_items({"x": True}),
            lambda: model.rebuild_slot_target(
                LyingDict({model.REBUILD_SLOT: 1})),
            lambda: model.rebuild_slot_target(
                {model.REBUILD_SLOT: True}),
            lambda: model.override_slots(Name("DBImplReadOnly"))):
        try:
            make()
        except ValueError:
            check(True, "exact ticker record refusal")
        else:
            check(False, "exact ticker record refusal")
    check(out == {"keep": 1}, "refused fill leaves map intact")
    check(model.ticker_map_items({"b": (1 << 64) + 2, "a": 1})
          == [("a", 1), ("b", 2)], "map counts read at u64 width")
    check(model.rebuild_slot_target(
        {model.REBUILD_SLOT: (1 << 64) + 7}) == 7,
        "rebuild target read at u64 width")
    for table in (model.DB_VTABLES, model.DB_OVERRIDES,
                  model.DB_OVERRIDES["DBImplReadOnly"]):
        try:
            table["DBImpl"] = {}
        except TypeError:
            check(True, "pinned vtable table read-only")
        else:
            check(False, "pinned vtable table read-only")

    # 0x6076062 (null map) and 0x6076153 (null name): zero pointer qwords are null
    for z in (0, 1 << 64):
        tr = []
        check(model.fill_ticker_map(z, [(0, "a")], [{0: 1}], 0, trace=tr) is False
              and tr == [], "null map qword %r returns False without locking" % (z,))
        out_z = {"old": 1}
        tr2 = []
        try:
            model.fill_ticker_map(out_z, [(0, z)], [{0: 1}], 0, trace=tr2)
        except model.LogicError as exc:
            check(str(exc) == model.LOGIC_ERROR_MESSAGE
                  and out_z == {}
                  and tr2 == ["lock:+0x38", "unlock:+0x38 (exception path)"],
                  "null name qword %r clears, locks, raises LogicError, unlocks" % (z,))
        else:
            check(False, "null name qword %r must raise LogicError" % (z,))
    # bool False must not alias a null pointer qword
    for fn, lbl in (
        (lambda: model.fill_ticker_map(False, [], [{}], 0), "bool False out refused"),
        (lambda: model.fill_ticker_map({}, [(0, False)], [{0: 1}], 0), "bool False name refused"),
    ):
        try:
            fn()
        except ValueError:
            check(True, lbl)
        else:
            check(False, lbl)

    print("%d checks passed" % CHECKS[0])


if __name__ == "__main__":
    main()
