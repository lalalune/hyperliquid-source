"""Tests for tools/zstd_decompress_cache_115.py.

Every expectation is grounded in the evidence packet
research/work-items/RE-001-zstd-decompress-cache-115/: the excerpts,
the census, and the catalogue's vendor attribution
(GetCachedZSTDUncompressData / ZSTD_createDCtx). Run:
    python3 tests/test_zstd_decompress_cache_115.py
"""

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "tools")))

from zstd_decompress_cache_115 import (
    Cache, Entry, SeedState, Table, build_table, claim, cpuid_picker,
    cpu_feature_flag, create_dctx, make_holder, mersenne_step,
    pick_index, table_params, teardown,
)


def check(name, cond):
    assert cond, name
    return 1


def main():
    n = 0

    # --- table params: ncpu <= 8 -> shift 3, count 8, alloc 0x208.
    n += check("ncpu 1", table_params(1) == (3, 8, 0x208))
    n += check("ncpu 8", table_params(8) == (3, 8, 0x208))
    # --- larger: smallest e >= 4 with (1 << e) >= ncpu.
    n += check("ncpu 9", table_params(9) == (4, 16, 0x408))
    n += check("ncpu 16", table_params(16) == (4, 16, 0x408))
    n += check("ncpu 17", table_params(17) == (5, 32, 0x808))
    n += check("ncpu 64", table_params(64) == (6, 64, 0x1008))
    n += check("ncpu 65", table_params(65) == (7, 128, 0x2008))
    n += check("ncpu 1024", table_params(1024) == (10, 1024, 0x10008))
    n += check("hardware_concurrency uses eax", table_params(2**57 + 1) == (3, 8, 0x208))
    n += check("signed high bit", table_params(0x80000000) == (3, 8, 0x208))
    n += check("largest signed power", table_params(1 << 30)
               == (30, 1 << 30, (1 << 36) + 8))
    for count in ((1 << 30) + 1, 0x7FFFFFFF):
        try:
            table_params(count)
        except ValueError:
            n += check("signed shift loop has no exit", True)
        else:
            raise AssertionError("nonterminating shift loop accepted")

    # --- fresh table: every entry null, marker -1, claim is itself.
    t = build_table(4)
    n += check("count 8", len(t.entries) == 8 and t.shift == 3)
    n += check("entries init", all(
        e.obj is None and e.marker == -1 and e.claim is e
        for e in t.entries))
    n += check("alloc bytes", t.alloc_bytes == 0x208)

    # --- CPUID picker: leaf 0 -> -1; else EBX>>24.
    n += check("picker no leaf", cpuid_picker(0, 0x01000000) == -1)
    n += check("picker cpu 3", cpuid_picker(1, 0x03000000) == 3)
    n += check("picker cpu 255", cpuid_picker(1, 0xFF000000) == 255)

    # --- LCG seed step (same step as open PR #3613).
    n += check("step 1", mersenne_step(1) == 0x41A7)
    n += check("step 0", mersenne_step(0) == 0)
    n += check("step 0x7fffffff stays", mersenne_step(0x7FFFFFFF) == 0x7FFFFFFF)
    n += check("step twice", mersenne_step(mersenne_step(1)) == mersenne_step(0x41A7))

    # --- pick_index: cpu path masks; -1 path advances the seed once.
    seed = SeedState(1)
    n += check("pick cpu path", pick_index(10, seed, 3) == 2)
    n += check("seed untouched on cpu path", seed.seed == 1)
    seed2 = SeedState(1)
    n += check("pick seed path", pick_index(-1, seed2, 3) == (0x41A7 & 7))
    n += check("seed advanced once", seed2.seed == 0x41A7)

    # --- claim: first claimer wins the shared slot, lazily creating.
    created = []
    t = build_table(4)
    obj, idx = claim(t, 3, SeedState(1), lambda: created.append(object()) or created[-1])
    n += check("first claim index", idx == 3)
    n += check("first claim creates once", len(created) == 1 and obj is created[0])
    n += check("slot now claimed", t.entries[3].claim is None)
    n += check("slot holds object", t.entries[3].obj is obj)
    # Second claim of the same slot: private fallback, index -1.
    obj2, idx2 = claim(t, 3, SeedState(1), lambda: created.append(object()) or created[-1])
    n += check("contention index -1", idx2 == -1)
    n += check("contention fresh object", obj2 is created[1] and obj2 is not obj)
    n += check("slot untouched by contention", t.entries[3].obj is obj)
    n += check("created twice total", len(created) == 2)
    # A different slot still claims shared.
    obj3, idx3 = claim(t, 5, SeedState(1), lambda: created.append(object()) or created[-1])
    n += check("other slot shared", idx3 == 5 and obj3 is created[2])
    # Claim with cpu -1 uses the seed path end to end.
    seed3 = SeedState(1)
    obj4, idx4 = claim(t, -1, seed3, lambda: created.append(object()) or created[-1])
    n += check("seed-path claim index", idx4 == (0x41A7 & 7))
    n += check("seed-path creates", obj4 is created[3])

    # --- teardown frees only owned slot objects, last-to-first.
    freed = []
    t2 = build_table(4)
    shared = []
    claim(t2, 0, SeedState(1), lambda: shared.append(object()) or shared[-1])
    claim(t2, 0, SeedState(1), lambda: shared.append(object()) or shared[-1])
    claim(t2, 7, SeedState(1), lambda: shared.append(object()) or shared[-1])
    got = teardown(t2, freed.append)
    n += check("teardown frees shared only", got == [shared[2], shared[0]])
    n += check("teardown frees in reverse", freed == [shared[2], shared[0]])
    n += check("table dead after teardown", not t2.alive and t2.entries == [])
    n += check("teardown twice frees nothing", teardown(t2, freed.append) == [])

    # --- create_dctx: size, pinned fields, CPU feature probe.
    d = create_dctx(0, 0)
    n += check("dctx size", d["size"] == 0x176F8)
    n += check("dctx 0x7638", d["fields"][0x7638] == 0x8000001)
    n += check("dctx 0x75e0", d["fields"][0x75E0] == 1)
    n += check("dctx movups 0x75b0/0x75b8",
               d["fields"][0x75B0] == 0 and d["fields"][0x75B8] == 0)
    n += check("dctx movups 0x75e8/0x75f0",
               d["fields"][0x75E8] == 0 and d["fields"][0x75F0] == 0)
    n += check("dctx last qword", d["fields"][0x176E8] == 0)
    n += check("dctx feature leaf<=6", d["fields"][0x75E4] == 0)
    n += check("unsigned maximum CPUID leaf", cpu_feature_flag(0x80000000, 0x108) == 1)
    n += check("low dword below leaf 7", cpu_feature_flag((1 << 32) + 6, 0x108) == 0)
    n += check("feature both bits", cpu_feature_flag(7, 0x108) == 1)
    n += check("feature bmi1 only", cpu_feature_flag(7, 0x8) == 0)
    n += check("feature bmi2 only", cpu_feature_flag(7, 0x100) == 0)
    n += check("feature neither", cpu_feature_flag(7, 0) == 0)
    n += check("feature extra bits ok", cpu_feature_flag(7, 0xFFFFFF08 | 0x100) == 1)

    # --- kind-7 holder factory.
    made = []
    h = make_holder(7, 0x2, 0x8000, lambda: made.append(object()) or made[-1])
    n += check("factory builds kind 7", h is not None)
    n += check("factory vtable", h["vtable"] == 0x64D7438 + 0x10)
    n += check("factory fields", h["field_c"] == 0x2 and h["field_10"] == 0x8000)
    n += check("factory dctx", h["dctx"] is made[0])
    n += check("factory zeroes",
               h["field_20"] == 0 and h["field_28"] == 0 and h["field_30"] == 0)
    n += check("factory size", h["size"] == 0x38)
    n += check("factory rejects 6", make_holder(6, 0, 0, lambda: None) is None)
    n += check("factory rejects 0x40", make_holder(0x40, 0, 0, lambda: None) is None)

    # --- native-width fields.
    n += check("seed dword width",
               mersenne_step((1 << 32) + 1) == mersenne_step(1))
    n += check("cpuid max leaf dword width",
               cpuid_picker(1 << 32, 0xFF000000) == -1)
    n += check("cpuid ebx dword width",
               cpuid_picker(1, (1 << 32) + 0xAB000000) == 0xAB)
    n += check("ncpu int32 width", table_params((1 << 32) + 8)
               == table_params(8))
    n += check("pick cpu/shift dword width",
               pick_index((1 << 32) + 5, SeedState(1), (1 << 32) + 3)
               == 5)
    n += check("feature leaf dword width",
               cpu_feature_flag((1 << 32) + 7, 0x108) == 1)
    h2 = make_holder(7 + 256, (1 << 32) + 2, (1 << 64) + 3,
                     lambda: object())
    n += check("holder kind byte / field widths",
               h2 is not None and h2["field_c"] == 2
               and h2["field_10"] == 3)

    # Native-width exactness: bool/float dword/qword spellings
    # refuse; a non-7 kind leaves its args unread.
    for make in (lambda: mersenne_step(True),
                 lambda: cpuid_picker(1.0, 0),
                 lambda: table_params(True),
                 lambda: pick_index(True, SeedState(1), 3),
                 lambda: cpu_feature_flag(7, "x"),
                 lambda: make_holder(True, 0, 0, lambda: None),
                 lambda: make_holder(7, 0, 1.0, lambda: None),
                 lambda: SeedState(1.0)):
        try:
            make()
        except ValueError:
            n += check("non-exact spelling refused", True)
        else:
            n += check("non-exact spelling refused", False)
    n += check("non-7 kind args unread",
               make_holder(6, True, "x", lambda: None) is None)

    # Exact table/entry/seed/cache shapes: duck-typed tables, a
    # float -1.0 marker aliasing the ownership word, tuple entries,
    # an inconsistent shift/count, a fake seed cell, and a respelled
    # cache flag/table all refuse; genuine shapes are unchanged.
    class _FakeSeed:
        def advance(self):
            return 5

    def _marker_float_table():
        t = build_table(4)
        claim(t, 0, SeedState(1), lambda: object())
        t.entries[0].marker = -1.0
        return t

    def _tuple_entries_table():
        t = build_table(4)
        t.entries = tuple(t.entries)
        return t

    def _shift_mismatch_table():
        t = build_table(4)
        t.shift = 5
        return t

    def _dead_table():
        t = build_table(4)
        teardown(t, lambda obj: None)
        return t

    def _fake_cache():
        c = Cache()
        c.built = "yes"
        c.table = "fake"
        return c

    for make in (lambda: teardown(_marker_float_table(), lambda o: None),
                 lambda: teardown(_tuple_entries_table(), lambda o: None),
                 lambda: claim(_shift_mismatch_table(), 3, SeedState(1),
                               lambda: object()),
                 lambda: claim(_dead_table(), 0, SeedState(1),
                               lambda: object()),
                 lambda: pick_index(-1, _FakeSeed(), 3),
                 lambda: _fake_cache().get(4),
                 lambda: claim(build_table(4), 0, SeedState(1), None),
                 lambda: make_holder(7, 0, 0, None)):
        try:
            make()
        except ValueError:
            n += check("non-exact shape refused", True)
        else:
            n += check("non-exact shape refused", False)
    cache = Cache()
    n += check("cache builds once exactly",
               cache.get(4) is cache.get(999) and cache.built is True)
    n += check("cpu path seed unread", pick_index(10, None, 3) == 2)
    n += check("teardown None still empty", teardown(None, None) == [])

    # --- deleted fields refuse with ValueError, before mutation.
    t = build_table(4)
    del t.entries[0].obj
    try:
        claim(t, 0, None, lambda: object())
    except ValueError:
        n += check("deleted entry.obj refused", True)
    else:
        raise AssertionError("deleted entry.obj accepted")
    n += check("claim word unmoved", t.entries[0].claim is t.entries[0])
    t = build_table(4)
    del t.alive
    try:
        teardown(t, lambda o: None)
    except ValueError:
        n += check("deleted table.alive refused", True)
    else:
        raise AssertionError("deleted table.alive accepted")
    seed = SeedState(1)
    del seed.seed
    try:
        seed.advance()
    except ValueError:
        n += check("deleted seed refused", True)
    else:
        raise AssertionError("deleted seed accepted")
    cache = Cache()
    del cache.built
    try:
        cache.get(4)
    except ValueError:
        n += check("deleted cache.built refused", True)
    else:
        raise AssertionError("deleted cache.built accepted")

    # teardown-61c1d60.objdump.txt 0x61c1da2: cmpq $0xffffffffffffffff, 0x8(%rbx)
    # tests the 64-bit qword representation of -1.
    t_qword = build_table(8)
    t_qword.entries[0].obj = "u64_owned"
    t_qword.entries[0].marker = 0xFFFFFFFFFFFFFFFF
    t_qword.entries[1].obj = "wrapped_owned"
    t_qword.entries[1].marker = -(1 << 64) - 1
    t_qword.entries[2].obj = "dword_only_not_owned"
    t_qword.entries[2].marker = 0xFFFFFFFF
    freed_q = []
    out_q = teardown(t_qword, freed_q.append)
    n += check("teardown qword marker -1 matches 0xffffffffffffffff and wraps mod 2^64",
               out_q == ["wrapped_owned", "u64_owned"] and freed_q == out_q)

    # claim-61c1e10.objdump.txt 0x61c1e6d (test %rax,%rax) and teardown 0x61c1d9d
    # (test %rdi,%rdi) treat integer pointer qwords 0 and 1<<64 as NULL.
    t_null_claim = build_table(8)
    t_null_claim.entries[0].obj = 0
    t_null_claim.entries[0].marker = 0
    t_null_claim.entries[1].obj = 1 << 64
    t_null_claim.entries[1].marker = 0
    created_q = []

    def mk_q():
        tok = f"fresh_{len(created_q)}"
        created_q.append(tok)
        return tok

    o0, i0 = claim(t_null_claim, 0, SeedState(1), mk_q)
    o1, i1 = claim(t_null_claim, 1, SeedState(1), mk_q)
    n += check("claim treats 0 and 1<<64 entry.obj as NULL and calls create",
               (o0, i0) == ("fresh_0", 0) and (o1, i1) == ("fresh_1", 1)
               and t_null_claim.entries[0].marker == -1
               and t_null_claim.entries[1].marker == -1)

    t_null_td = build_table(8)
    t_null_td.entries[0].obj = 0
    t_null_td.entries[1].obj = 1 << 64
    out_null_td = teardown(t_null_td, None)
    n += check("teardown skips 0 and 1<<64 pointer qwords without needing free",
               out_null_td == [] and not t_null_td.alive)

    print("all %d tests passed" % n)
    return 0


if __name__ == "__main__":
    sys.exit(main())
