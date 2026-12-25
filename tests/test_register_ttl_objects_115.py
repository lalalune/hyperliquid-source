"""Tests for tools/register_ttl_objects_115.py.

Exercises the RegisterTtlObjects behavior end-to-end: library
registration, the three factory entries in order, the
PatternEntry matcher (empty-vector exact match), creator
dispatch (MergeOperator / CompactionFilterFactory /
CompactionFilter), the std::function manager ops, the
pthread_once exactly-once semantics from both trigger entry
points, the out-slot install/replace contract, the count
results, and vector growth.  Run from the repository root:

    python3 tests/test_register_ttl_objects_115.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from register_ttl_objects_115 import (  # noqa: E402
    CREATORS, FILTER_CTOR, FILTER_FACTORY_CTOR, FILTER_FACTORY_VTABLE,
    FILTER_OPTIONS, FILTER_SIZE, FILTER_VTABLE, LIBRARY_COUNTS,
    LIBRARY_NAME, LIBRARY_TYPEINFO, LIBRARY_VTABLE,
    MERGE_OPERATOR_CTOR, MERGE_OPERATOR_OPTIONS,
    MERGE_OPERATOR_SIZE, MERGE_OPERATOR_VTABLE, PATTERN_VTABLE,
    FactoryEntry, GrowableVector, ObjectLibrary, ObjectRegistry,
    OutSlot, PatternEntry, StdFunction, TtlCompactionFilter,
    TtlCompactionFilterFactory, TtlMergeOperator, _reset_state,
    create, create_column_family_with_ttl, db_with_ttl_open,
    register_ttl_objects, sanitize_options,
    create_compaction_filter_from_factory,
)

CHECKS = [0]


def check(cond, msg):
    CHECKS[0] += 1
    assert cond, msg


# --- registration ------------------------------------------------------

reg = register_ttl_objects()
check(len(reg.libraries.items) == 1, "one library registered")
lib = reg.libraries.items[0]
check(lib.name == LIBRARY_NAME, "library name is 'TTL'")
check(lib.counts == LIBRARY_COUNTS, "library counts are 0x100000001")
check(lib.vtable == LIBRARY_VTABLE, "library cb vtable")
check(lib.typeinfo == LIBRARY_TYPEINFO, "library cb typeinfo")
check(lib.map_buckets == 1, "map starts with a single bucket")
check(lib.map_max_load_factor == 1.0, "map max load factor is 1.0")
check(lib.mutex_locked is False, "mutex released after registration")
check(sorted(lib.entries) == ["CompactionFilter",
                              "CompactionFilterFactory",
                              "MergeOperator"],
      "exactly the three map keys")
check(len(lib.find_factory("MergeOperator")) == 1,
      "one entry under MergeOperator")
check(len(lib.find_factory("CompactionFilterFactory")) == 1,
      "one entry under CompactionFilterFactory")
check(len(lib.find_factory("CompactionFilter")) == 1,
      "one entry under CompactionFilter")
check(lib.find_factory("NoSuch") == [], "absent key yields empty vector")

mo_entry = lib.find_factory("MergeOperator")[0]
cff_entry = lib.find_factory("CompactionFilterFactory")[0]
cf_entry = lib.find_factory("CompactionFilter")[0]
check(mo_entry.pattern_entry.pattern == "TtlMergeOperator",
      "MO pattern is TtlMergeOperator")
check(cff_entry.pattern_entry.pattern == "TtlCompactionFilterFactory",
      "CFF pattern is TtlCompactionFilterFactory")
check(cf_entry.pattern_entry.pattern == "TtlCompactionFilter",
      "CF pattern is TtlCompactionFilter")
for entry in (mo_entry, cff_entry, cf_entry):
    check(entry.pattern_entry.elements == [],
          "TTL entries have no sub-pattern elements")
    check(entry.pattern_entry.flag == 1, "flag byte is 1")
    check(entry.pattern_entry.sub_patterns == [],
          "no sub-patterns")
    check(entry.pattern_entry.pattern_length ==
          len(entry.pattern_entry.pattern),
          "pattern-length copy matches")
    check(entry.functor == 0, "functor storage is zero")
    check(entry.pattern_entry.vtable == PATTERN_VTABLE,
          "PatternEntry vtable")
check(mo_entry.vtable == 0x64D86A0, "MO factory vtable")
check(cff_entry.vtable == 0x64D9D38, "CFF factory vtable")
check(cf_entry.vtable == 0x64D7DA0, "CF factory vtable")
check(mo_entry.manager == 0x62009A0, "MO manager")
check(cff_entry.manager == 0x62009D0, "CFF manager")
check(cf_entry.manager == 0x6200A00, "CF manager")
check(mo_entry.invoker == 0x62056B0, "MO invoker")
check(cff_entry.invoker == 0x6205C60, "CFF invoker")
check(cf_entry.invoker == 0x6202CA0, "CF invoker")
check(mo_entry.creator is CREATORS["MergeOperator"], "MO creator row")
check(cff_entry.creator is CREATORS["CompactionFilterFactory"],
      "CFF creator row")
check(cf_entry.creator is CREATORS["CompactionFilter"], "CF creator row")

# FactoryEntry layout: +0x08 PatternEntry*, +0x20 manager,
# +0x28 invoker; D2 destroys the function (manager op 3) and
# deletes the PatternEntry; D0 is D2 plus the free.
victim = FactoryEntry("MergeOperator", "TtlMergeOperator",
                      CREATORS["MergeOperator"])
victim.destroy_d2()
check(victim.destroyed, "D2 marks the entry destroyed")
check(victim.pattern_entry is None, "D2 deletes the PatternEntry")
victim2 = FactoryEntry("CompactionFilter", "TtlCompactionFilter",
                       CREATORS["CompactionFilter"])
victim2.destroy_d0()
check(victim2.destroyed, "D0 destroys the entry too")

# --- PatternEntry matcher (exact-match only) ---------------------------

check(mo_entry.matches("TtlMergeOperator"), "exact pattern matches")
check(not mo_entry.matches("TtlMergeOperatorX"),
      "longer query does not match (exact only)")
check(not mo_entry.matches("TtlMergeOperato"),
      "shorter query does not match")
check(not mo_entry.matches("ttlmergeoperator"),
      "matching is case-sensitive")
check(cff_entry.matches("TtlCompactionFilterFactory"),
      "CFF exact pattern matches")
check(not cff_entry.matches("TtlCompactionFilterFactor"),
      "CFF shorter query does not match")
check(cf_entry.matches("TtlCompactionFilter"), "CF exact matches")
check(not cf_entry.matches("TtlCompactionFilter "),
      "CF trailing space does not match")

# The matcher still implements the element protocol (PR #3983):
# with non-empty elements and equal length, flag (+0x48) decides
# (0x61f845c -> 0x61f8550); with flag=0 (or longer queries), the
# prefix plus element sequence decides.
pe = PatternEntry("TtlMergeOperator")
pe.elements = [("://test", 2)]
check(pe.matches("TtlMergeOperator"),
      "equal-length query matches when flag (+0x48) is non-zero (0x61f8550)")
pe.flag = 0
check(not pe.matches("TtlMergeOperator"),
      "equal-length query rejected when flag (+0x48) is zero (0x61f8550)")
check(pe.matches("TtlMergeOperator://test"),
      "mode-2 element matches the full tail")
check(not pe.matches("TtlMergeOperator://tes"),
      "mode-2 element rejects a partial tail")

# --- creator dispatch ----------------------------------------------------

slot = OutSlot()
obj = create(reg, "MergeOperator", "TtlMergeOperator", slot)
check(isinstance(obj, TtlMergeOperator), "create MO yields the operator")
check(slot.ptr is obj, "MO creator installs into the out slot")
check(obj.wrapped is None, "MO creator builds an empty wrapped operator")
check(obj.wrapped_cb is None, "MO wrapped control block is null")
check(obj.clock is None, "MO creator builds a null clock")
check(obj.vtable == MERGE_OPERATOR_VTABLE, "MO vtable")
check(obj.size == MERGE_OPERATOR_SIZE, "MO size is 0x38")
check(obj.options == [("TtlMergeOptions", 0x6509480,
                       "wrapped_shared_ptr")],
      "MO registers TtlMergeOptions")
check(obj.options_vector == [], "MO +0x08 vector starts empty")

slot2 = OutSlot()
obj2 = create(reg, "CompactionFilterFactory",
              "TtlCompactionFilterFactory", slot2)
check(isinstance(obj2, TtlCompactionFilterFactory),
      "create CFF yields the factory")
check(slot2.ptr is obj2, "CFF creator installs into the out slot")
check(obj2.ttl == 0, "CFF creator builds ttl 0")
check(obj2.clock is None, "CFF creator builds a null clock")
check(obj2.wrapped is None, "CFF creator builds an empty wrapped factory")
check(obj2.vtable == FILTER_FACTORY_VTABLE, "CFF vtable")
check(obj2.size == 0x40, "CFF size is 0x40")
check(obj2.options == [("UserOptions", 0x6509400,
                        "wrapped_shared_ptr"),
                       ("TTL", 0x6509440, "ttl")],
      "CFF registers UserOptions and TTL")

obj3 = create(reg, "CompactionFilter", "TtlCompactionFilter")
check(isinstance(obj3, TtlCompactionFilter),
      "create CF yields the filter")
check(obj3.ttl == 0, "CF creator builds ttl 0")
check(obj3.clock is None, "CF creator builds a null clock")
check(obj3.filter is None, "CF creator builds a null filter")
check(obj3.owned is None, "CF creator builds an empty owned pointer")
check(obj3.vtable == FILTER_VTABLE, "CF vtable")
check(obj3.size == FILTER_SIZE, "CF size is 0x40")
check(obj3.options == [("TTL", 0x6509440, "ttl"),
                       ("UserFilter", 0x65093C0, "filter")],
      "CF registers TTL and UserFilter")

check(create(reg, "MergeOperator", "nope", OutSlot()) is None,
      "create returns None when the pattern does not match")
check(create(reg, "NoSuch", "TtlMergeOperator", OutSlot()) is None,
      "create on an absent name returns None")
check(create(ObjectRegistry(), "MergeOperator", "TtlMergeOperator",
             OutSlot()) is None,
      "create on an empty registry returns None")

# Out-slot install replaces and D1-destroys the previous object.
old = TtlMergeOperator()
slot3 = OutSlot()
slot3.install(old)
check(slot3.ptr is old, "slot holds the first object")
new = TtlMergeOperator()
slot3.install(new)
check(slot3.ptr is new, "slot holds the replacement")
check(old.destroyed_via_d1, "previous object destroyed via D1")
check(slot3.disposed == [old], "disposed list records the old object")

# --- std::function manager protocol --------------------------------------

fn = StdFunction(0x6208290, 0x6201000, 0x6200A30,
                 "register-manager-typeinfo")
# Every manager returns `xor %eax,%eax` (0x6201010, 0x6201032,
# 0x6200a13, 0x6200a2a): no op reports true.
to = [None]
check(fn.manager_call(to, [0x6208290], 0) is False,
      "manager op 0 returns false")
check(to[0] == "register-manager-typeinfo",
      "manager op 0 stores the typeinfo")
to = [None]
src = [0x6208290]
check(fn.manager_call(to, src, 1) is False,
      "manager op 1 returns false")
check(to[0] is src,
      "manager op 1 stores the source address (0x620100d mov %rsi,(%rdi))")
to = [None]
check(fn.manager_call(to, [0x6208290], 2) is False,
      "manager op 2 returns false")
check(to[0] == 0x6208290,
      "register manager op 2 copies the functor qword (0x620101d)")
to = ["keep"]
check(fn.manager_call(to, [0x6208290], 3) is False and to == ["keep"],
      "manager op 3 returns false and writes nothing")
for creator in CREATORS.values():
    cfn = StdFunction(0, creator["manager"], creator["invoke"],
                      creator["typeinfo"])
    to = ["keep"]
    check(cfn.manager_call(to, [1], 2) is False and to == ["keep"],
          "creator manager op 2 writes nothing (0x6200a0d)")
clone = fn.clone()
check(clone.functor == fn.functor and clone.manager == fn.manager
      and clone.invoker == fn.invoker,
      "clone copies the (manager, invoker) pair bitwise")
to = ["keep"]
check(fn.manager_call(to, [1], 9) is False and to == ["keep"],
      "unknown manager op returns false and writes nothing (0x620101b)")
to = [None]
fn.manager_call(to, [1], 1 << 32)
check(to[0] == "register-manager-typeinfo",
      "manager op is compared as a dword (test %edx,%edx)")

# --- pthread_once exactly-once, both trigger paths -----------------------

_reset_state()
reg_a = db_with_ttl_open()
check(len(reg_a.libraries.items) == 1,
      "Open registers the TTL library")
check(reg_a.libraries.items[0].name == "TTL",
      "Open registers the TTL library by name")
reg_b = create_column_family_with_ttl()
check(reg_b is reg_a, "CreateColumnFamily reuses the same registry")
check(len(reg_b.libraries.items) == 1,
      "second trigger does not register a second library")
reg_c = db_with_ttl_open()
check(len(reg_c.libraries.items) == 1,
      "third trigger still leaves one library")

# --- count ---------------------------------------------------------------

total, element_count = lib.count()
check(total == 3, "count returns 3 total entries")
check(element_count == 3, "count returns element count 3")
check(lib.mutex_locked is False, "count releases the mutex")

# --- consumers -----------------------------------------------------------

merge, filt, factory = sanitize_options(3600, clock="clock",
                                        wrapped_merge="wrapped-mo",
                                        wrapped_factory="wrapped-cff",
                                        wrapped_filter="wrapped-cf")
check(isinstance(merge, TtlMergeOperator), "SanitizeOptions builds MO")
check(merge.wrapped == "wrapped-mo", "SanitizeOptions passes the wrapped MO")
check(merge.clock == "clock", "SanitizeOptions passes the clock to MO")
check(isinstance(filt, TtlCompactionFilter),
      "SanitizeOptions builds the filter")
check(filt.ttl == 3600, "SanitizeOptions passes ttl to the filter")
check(filt.filter == "wrapped-cf",
      "SanitizeOptions passes the wrapped filter")
check(isinstance(factory, TtlCompactionFilterFactory),
      "SanitizeOptions builds the factory")
check(factory.ttl == 3600, "SanitizeOptions passes ttl to the factory")
check(factory.wrapped == "wrapped-cff",
      "SanitizeOptions passes the wrapped factory")

made = create_compaction_filter_from_factory(factory, 60)
check(isinstance(made, TtlCompactionFilter),
      "CreateCompactionFilter builds a filter")
check(made.ttl == 60, "CreateCompactionFilter passes ttl")

# --- vector growth ---------------------------------------------------------

vec = GrowableVector()
for i in range(5):
    vec.append(i)
check(len(vec) == 5, "five items appended")
check(vec.capacity == 8, "vector doubled to 8")
check(vec.items == [0, 1, 2, 3, 4], "vector order preserved")

reg2 = ObjectRegistry()
for i in range(3):
    reg2.append_library(ObjectLibrary("lib%d" % i))
check(len(reg2.libraries.items) == 3, "three libraries appended")
check(reg2.libraries.capacity == 4, "libraries vector doubled to 4")

# --- pinned addresses ------------------------------------------------------

check(MERGE_OPERATOR_CTOR == 0x6205560, "MO ctor address")
check(FILTER_FACTORY_CTOR == 0x6205790, "CFF ctor address")
check(FILTER_CTOR == 0x6202A10, "CF ctor address")
check(MERGE_OPERATOR_OPTIONS == ("TtlMergeOptions", 0x6509480),
      "MO option global")
check(FILTER_OPTIONS == (("TTL", 0x6509440),
                         ("UserFilter", 0x65093C0)),
      "CF option globals")

# A clone is the same std::function value: it keeps the bound
# target, so invoking the clone dispatches like the original.
bound = StdFunction(0, 0x6201000, 0x6200A30, "typeinfo",
                    target=lambda name: "created:" + name)
check(bound.clone().invoke("MergeOperator") == "created:MergeOperator",
      "clone keeps the bound target")
check(StdFunction(0, 1, 2, "typeinfo").clone().target is None,
      "unbound clone stays unbound")

# ASCII digits only: str.isdigit() also accepts non-ASCII digits.
pe3 = PatternEntry("X"); pe3.elements = [(":", 3)]
check(not pe3.matches("X:\uff14\uff12"), "mode 3 tail rejects non-ASCII digits")
check(pe3.matches("X:42"), "mode 3 tail still accepts ASCII digits")
pe4 = PatternEntry("X"); pe4.elements = [(":", 4)]
check(not pe4.matches("X:\uff14\uff12.5"), "mode 4 tail rejects non-ASCII digits")

# Tail rules of 0x61f8430: mode 1 needs a non-empty remainder
# (0x61f85a8..0x61f85b2); mode 4 allows one '.' anywhere and needs a
# digit (0x61f8640..0x61f866e, 0x61f8615).
pe1 = PatternEntry("X"); pe1.elements = [(":", 1)]
check(not pe1.matches("X:"), "mode 1 tail rejects an exhausted query")
check(pe1.matches("X:a"), "mode 1 tail accepts a non-empty remainder")
pe0 = PatternEntry("X"); pe0.elements = [(":", 0)]
check(pe0.matches("X:"), "mode 0 tail accepts an exhausted query")
for tail, want in (("5.", True), (".5", True), ("-1.5", True), ("42", True),
                   ("1.2.3", False), (".", False), ("-", False),
                   ("", False), ("1.x", False)):
    check(pe4.matches("X:" + tail) is want, "mode 4 tail %r" % tail)

# Binary 0x61f8430 / 0x61f8280 / 0x61f8670 fidelity:
# 1) flag (+0x48) low byte gates equal-length match when elements non-empty
pe_flag = PatternEntry("Foo")
pe_flag.elements = [(":", 1)]
pe_flag.flag = 0x100  # low byte 0 -> cmpb $0, 0x48(%rdi) fails
check(not pe_flag.matches("Foo"),
      "equal-length check tests low byte of flag (+0x48)")
pe_flag.flag = 0x101  # low byte 1 -> succeeds
check(pe_flag.matches("Foo"),
      "equal-length check accepts non-zero low byte of flag (+0x48)")
# Empty element vector ignores flag (0x61f8580).
pe_empty = PatternEntry("Foo")
pe_empty.flag = 0
check(pe_empty.matches("Foo"),
      "empty elements path skips flag check (0x61f8580)")
# 2) pointer (+0x50) minimum length offset (0x61f8465..0x61f846f)
pe_off = PatternEntry("Foo")
pe_off.elements = [(":", 0)]
pe_off.pointer = 3  # requires len(name) >= 3 + 3 == 6
check(not pe_off.matches("Foo:a"),
      "pointer (+0x50) rejects query shorter than pointer + plen")
check(pe_off.matches("Foo:ab"),
      "pointer (+0x50) accepts query of length pointer + plen")
# 3) pattern_length (+0x28) passed to 0x61f8430 for primary pattern (0x61f868f)
pe_plen = PatternEntry("Foo")
pe_plen.pattern_length = 4
check(not pe_plen.matches("Foo"),
      "mismatched pattern_length (+0x28) rejects primary exact match")
pe_plen.sub_patterns = ["Foo"]
check(pe_plen.matches("Foo"),
      "sub_patterns use their own length (0x61f86c1)")
# 4) _elem_match empty element on mode != 2 (0x61f82b6) and pos > qlen (0x61f85a6)
pe_el = PatternEntry("X")
check(pe_el._elem_match(2, "ab", 0, "") == 3,
      "empty element with mode != 2 skips find and returns pos + 1")
check(pe_el._elem_match(3, "ab", 2, "") == -1,
      "pos + len(elem) > qlen returns -1 (0x61f8294)")
pe_over = PatternEntry("X")
pe_over.elements = [(":", 0), ("", 0)]
check(not pe_over.matches("X:"),
      "mode 0 tail still rejects pos > len(name) (0x61f85a6)")
check(pe_over.matches("X:a"),
      "mode 0 empty second element advances by 1 into available char")

import register_ttl_objects_115 as _rttl
_first_creator = next(iter(_rttl.CREATORS.values()))
for _np in (0, 1 << 64):
    _slot = _rttl.OutSlot()
    _slot.ptr = _np
    _obj = object()
    check(_slot.install(_obj) is _obj and _slot.disposed == [],
          "OutSlot.install treats zero qword %#x as null" % _np)
    _fn = _rttl.FactoryEntry("y", "Y", _first_creator)
    _fn.manager = _np
    _fn.destroy_d2()
    check(_fn.destroyed and _fn.pattern_entry is None,
          "FactoryEntry.destroy_d2 treats zero qword manager %#x as null" % _np)

print("%d checks passed" % CHECKS[0])
