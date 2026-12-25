"""Tests for tools/registry_create_115.py (RE-001, node #115).

Run directly (pytest is not installed on this VM):
    python3 tests/test_registry_create_115.py

Every check is target-grounded: hash vectors come from the system
libstdc++ _Hash_bytes (same seed 0xc70f6907 the binary passes),
the Status messages are the verbatim .rodata strings, and the
registry/find/translator behaviour is the pinned binary contract.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from registry_create_115 import (  # noqa: E402
    CountedPtr, FactoryEntry, FoundFactory, PatternEntry, PtrSlot,
    Registry, RegistryEntry, RegistryMap, SharedPtrSlot, StatisticsImpl,
    Status, create_by_name, delete_object, find_factory, hash_bytes,
    manager_call, submatch,
    COUNTED_STATS_VPTR, FUNCTOR_TYPEINFO, HASH_SEED,
    INVALID_ARGUMENT, MSG_COULD_NOT_LOAD, MSG_UNGUARDED, NOT_SUPPORTED,
    STATISTICS_IMPL_SIZE, STATISTICS_IMPL_VPTR, TYPE_KEY,
    TYPE_KEY_HASH,
)

CHECKS = 0
FAILED = []


def check(label, got, want):
    global CHECKS
    CHECKS += 1
    if got != want:
        FAILED.append("%s: got %r, want %r" % (label, got, want))


def check_true(label, cond):
    check(label, bool(cond), True)


# --- _Hash_bytes: ground truth from libstdc++ (seed 0xc70f6907) -----
HASH_VECTORS = [
    ("", 0x553E93901E462A6E),
    ("a", 0x454DDEE488C1ED6B),
    ("ab", 0x4C4DA6CD289C737B),
    ("abc", 0x32D82BF8ED3DBA39),
    ("abcd", 0xDE775125ACD50B28),
    ("abcde", 0x0B41619C0ED21531),
    ("abcdef", 0x22C38F395B703657),
    ("abcdefg", 0xDEEE6830A3AF82AF),
    ("abcdefgh", 0x783DB3E38DB898BB),
    ("abcdefghi", 0xB4EC9257851C8AAF),
    ("abcdefghij", 0xFA624D09F1A9F8AC),
    ("abcdefghijk", 0x32F6FAA7D12FBCE5),
    ("abcdefghijkl", 0x16D1A3AACFC6C5C8),
    ("Statistics", 0xD971F53C71278410),
    ("BasicStatistics", 0x09C2C29A91E52549),
    ("TableFactory", 0x5FC34B207B5C1B2E),
    ("x", 0xB83113FAB581D78F),
    ("yy", 0xA93A94DA8B9808C9),
    ("zzz", 0x03821B3258CCE906),
    ("123456789012345678901234567890", 0xD4565F4A9A155886),
    ("a=b", 0x63AB3E16F778F624),
    ("{a=1;b=2}", 0x39B78C1FA2329413),
]
for text, want in HASH_VECTORS:
    check("hash_bytes(%r)" % text, hash_bytes(text), want)
check("hash seed", HASH_SEED, 0xC70F6907)
check("Statistics hash", TYPE_KEY_HASH, 0xD971F53C71278410)
check("Statistics bucket13", TYPE_KEY_HASH % 13, 4)
check("Statistics bucket7", TYPE_KEY_HASH % 7, 3)

# --- Status builder 0x61cf670 ----------------------------------------
check("status ok", Status.ok(), Status(0, 0, None, 0))
check_true("status ok is_ok", Status.ok().is_ok())
s = Status.build(3, 0, "Could not load Statistics", "Foo")
check("status code", s.code, 3)
check("status subcode", s.subcode, 0)
check("status severity", s.severity, 0)
check("status msg1+msg2", s.msg, "Could not load Statistics: Foo")
s2 = Status.build(4, 0, "Cannot make a shared Statistics from unguarded one ")
check("status msg1 only", s2.msg,
      "Cannot make a shared Statistics from unguarded one ")
check("status msg2 empty", Status.build(4, 0, "m", ""), Status(4, 0, "m", 0))
check("status msg2 none", Status.build(4, 0, "m", None), Status(4, 0, "m", 0))

# --- PatternEntry matching (0x61f8670 / 0x61f8430 / 0x61f8280) ---------
basic = PatternEntry("BasicStatistics")
check("match exact", basic.matches("BasicStatistics"), True)
check("match case", basic.matches("basicstatistics"), False)
check("match longer", basic.matches("BasicStatistics2"), False)
check("match shorter", basic.matches("BasicStatistic"), False)
check("match empty", basic.matches(""), False)
check("match other type", basic.matches("TableFactory"), False)
check("entry name", basic.entry_name(), "BasicStatistics")
check("entry name length", basic.name_length, 15)
check("entry flag", basic.flag, 1)
check("entry offset", basic.offset, 0)

# Prefix-plus-token patterns: flag 1, offset 0, sub-patterns.
pref = PatternEntry("Foo", flag=1, offset=0,
                    sub_patterns=[(2, "Bar")])
check("prefix literal match", pref.matches("FooBar"), True)
check("prefix literal no", pref.matches("FooBaz"), False)
check("prefix literal bare", pref.matches("Foo"), True)
pint = PatternEntry("N", flag=1, offset=0, sub_patterns=[(3, "")])
check("prefix int match", pint.matches("N42"), True)
check("prefix int neg", pint.matches("N-7"), True)
check("prefix int bare", pint.matches("N"), True)
check("prefix int junk", pint.matches("N4x"), False)
pfloat = PatternEntry("F", flag=1, offset=0, sub_patterns=[(4, "")])
check("prefix float match", pfloat.matches("F1.5"), True)
check("prefix float int", pfloat.matches("F12"), True)
check("prefix float no", pfloat.matches("F."), False)
# Flag 0 blocks the whole-query path when sub-patterns exist.
noflag = PatternEntry("Foo", flag=0, offset=0, sub_patterns=[(2, "Bar")])
check("flag0 whole query", noflag.matches("Foo"), False)
check("flag0 prefix still", noflag.matches("FooBar"), True)
# Extra patterns (0x30 vector) are tried after the own name.
extra = PatternEntry("One", extra_patterns=[("Two", 3)])
check("extra pattern", extra.matches("Two"), True)
check("extra own name", extra.matches("One"), True)
check("extra neither", extra.matches("Three"), False)

# Multi-segment patterns (0x61f8430): sub_patterns[0]'s separator is
# matched literally (0x61f84d6: mov $2,%edx), then each subsequent
# entry's separator is matched with the previous entry's mode
# (0x61f84f6: mov 0x20(%r12),%edx), and the last entry's mode validates
# the trailing suffix query[pos:] (0x61f8598..0x61f866e).
p_multi = PatternEntry("Foo", flag=0, offset=0,
                       sub_patterns=[(3, ":"), (2, ".txt")])
check("multi int+suffix match", p_multi.matches("Foo:42.txt"), True)
check("multi int+suffix neg", p_multi.matches("Foo:-7.txt"), True)
check("multi int+suffix non-digit", p_multi.matches("Foo:4x.txt"), False)
check("multi int+suffix empty token", p_multi.matches("Foo:.txt"), False)
check("multi int+suffix wrong tail", p_multi.matches("Foo:42.bin"), False)
check("multi int+suffix extra tail", p_multi.matches("Foo:42.txt!"), False)
p_float_sep = PatternEntry("P", flag=0, offset=0,
                           sub_patterns=[(4, "="), (3, ":")])
check("multi float+int match", p_float_sep.matches("P=1.5:99"), True)
check("multi float+int bad float", p_float_sep.matches("P=1.2.3:99"), False)
check("multi float+int bad int", p_float_sep.matches("P=1.5:9x"), False)
p_str_tail = PatternEntry("S", flag=0, offset=0,
                          sub_patterns=[(1, ":"), (1, "/")])
check("multi wildcard match", p_str_tail.matches("S:abc/def"), True)
check("multi wildcard empty first", p_str_tail.matches("S:/def"), False)
check("multi wildcard empty tail", p_str_tail.matches("S:abc/"), False)
p_opt_tail = PatternEntry("O", flag=0, offset=0, sub_patterns=[(0, ":")])
check("optional tail empty ok", p_opt_tail.matches("O:"), True)
check("optional tail non-empty ok", p_opt_tail.matches("O:anything"), True)

# submatch unit cases (0x61f8280).
check("submatch literal eof ok", submatch(2, "Bar", "FooBar", 3), 6)
check("submatch literal non-eof ok", submatch(2, ":", "Foo:42", 3), 4)
check("submatch literal no", submatch(2, "Bar", "FooBaz", 3), -1)
check("submatch int before sep", submatch(3, ".txt", "12.txt", 0), 6)
check("submatch int neg before sep", submatch(3, ":", "-12:rest", 0), 4)
check("submatch int rejects sep at pos", submatch(3, ":", ":rest", 0), -1)
check("submatch int rejects junk before sep", submatch(3, ":", "12x:rest", 0), -1)
check("submatch int none", submatch(3, ":", "x:", 0), -1)
check("submatch float before sep", submatch(4, ":", "1.5:rest", 0), 4)
check("submatch float dot before sep", submatch(4, ":", ".5:rest", 0), 3)
check("submatch float double dot", submatch(4, ":", "1.2.3:rest", 0), -1)
check("submatch float none", submatch(4, ":", ".:rest", 0), -1)
check("submatch wildcard mode consumes sep", submatch(1, "ab", "xxab12", 0), 4)
check("submatch wildcard rejects sep at pos", submatch(1, "ab", "ab12", 0), -1)
# ASCII digits only: str.isdigit() also accepts non-ASCII digits.
check("submatch int non-ascii", submatch(3, ":", "\uff14\uff12:", 0), -1)
check("submatch float non-ascii", submatch(4, ":", "\uff14\uff12.5:", 0), -1)
check("pattern int non-ascii", pint.matches("N\uff14\uff12"), False)
check("pattern float non-ascii", pfloat.matches("F\uff14\uff12.5"), False)

# --- Manager 0x606fa50 -----------------------------------------------
dest = [None]
check("manager op0", manager_call(0, dest)[0], 0)
check("manager op0 typeinfo", dest[0], FUNCTOR_TYPEINFO)
dest = [None]
check("manager op1", manager_call(1, dest, "FUNCTOR")[0], 0)
check("manager op1 ptr", dest[0], "FUNCTOR")
check("manager op2 noop", manager_call(2, [None])[0], 0)
check("manager op3 noop", manager_call(3, [None])[0], 0)

# --- RegistryMap: linear walk (<= 20) and hash walk (> 20) ----------
def build_map(keys, bucket_count=1):
    m = RegistryMap(bucket_count)
    for k in keys:
        m.insert(k, ["factory-for-" + k])
    return m


small_keys = ["TableFactory", "MemTable", "BlockBasedTable", TYPE_KEY,
              "SkipListFactory"]
small = build_map(small_keys)
check("map small count", small.element_count, 5)
check("map small find", small.find(TYPE_KEY), ["factory-for-Statistics"])
check("map small find other", small.find("MemTable"),
      ["factory-for-MemTable"])
check("map small miss", small.find("Nope"), None)
check("map small buckets", small.bucket_count, 5)
try:
    small.insert(TYPE_KEY, ["dup"])
    check("map duplicate raises", False, True)
except KeyError:
    check("map duplicate raises", True, True)

big_keys = ["Type%02d" % i for i in range(24)] + [TYPE_KEY]
big = build_map(big_keys)
check("map big count", big.element_count, 25)
check("map big buckets", big.bucket_count, 29)
check("map big find stats", big.find(TYPE_KEY), ["factory-for-Statistics"])
for k in big_keys:
    check("map big find %s" % k, big.find(k), ["factory-for-" + k])
check("map big miss", big.find("Type99"), None)
# The Statistics node sits in the bucket the binary's hash picks.
node = big._find_node(TYPE_KEY)
check("map big node hash", node["hash"], TYPE_KEY_HASH)
check("map big node bucket",
      big.buckets[TYPE_KEY_HASH % big.bucket_count] is node, True)
# Exactly 20 elements still takes the linear walk.
edge = build_map(["K%02d" % i for i in range(19)] + [TYPE_KEY])
check("map edge count", edge.element_count, 20)
check("map edge find", edge.find(TYPE_KEY), ["factory-for-Statistics"])

# --- find_factory 0x6076620 ------------------------------------------
def registry_with(*factories, parent=None):
    reg = Registry(parent=parent)
    entry = RegistryEntry()
    for factory in factories:
        entry.map.insert(TYPE_KEY, [factory])
    reg.add_entry(entry)
    return reg


basic_factory = FactoryEntry(PatternEntry("BasicStatistics"))
reg = registry_with(basic_factory)
found = find_factory(reg, "BasicStatistics")
check_true("find found", found.found)
check("find manager", found.manager, 0x606FA50)
check("find creator is basic", found.creator is basic_factory.creator, True)
check("find functor zero", found.functor, bytes(16))
check("find no match", find_factory(reg, "Other").found, False)
check("find empty registry", find_factory(Registry(), "BasicStatistics").found,
      False)
check("find none registry", find_factory(None, "BasicStatistics").found, False)

# Later entries shadow earlier ones (vector walked last-to-first).
first = FactoryEntry(PatternEntry("BasicStatistics"))
second = FactoryEntry(PatternEntry("BasicStatistics"))
reg2 = Registry()
e1, e2 = RegistryEntry(), RegistryEntry()
e1.map.insert(TYPE_KEY, [first])
e2.map.insert(TYPE_KEY, [second])
reg2.add_entry(e1)
reg2.add_entry(e2)
check("find shadowing", find_factory(reg2, "BasicStatistics").creator
      is second.creator, True)

# Parent recursion: the child has no match, the parent does.
child = Registry(parent=registry_with(basic_factory))
check("find parent", find_factory(child, "BasicStatistics").found, True)
check("find parent miss", find_factory(child, "Other").found, False)
# A matching entry with a null manager (0x607676f) leaves the result
# empty: 0x607679e/0x60767ab step to the next vector entry, skipping the
# other factories of this one, and then to the parent.
for null in (None, 0, 1 << 64):
    empty = FactoryEntry(PatternEntry("BasicStatistics"))
    empty.manager = null
    shadowed = FactoryEntry(PatternEntry("BasicStatistics"))
    reg_null = Registry()
    for factories in ([first], [empty, shadowed]):
        entry_null = RegistryEntry()
        entry_null.map.insert(TYPE_KEY, factories)
        reg_null.add_entry(entry_null)
    check("find null manager %r steps to the next entry" % null,
          find_factory(reg_null, "BasicStatistics").creator
          is first.creator, True)
    check("find null manager %r falls back to the parent" % null,
          find_factory(registry_with(empty, parent=registry_with(second)),
                       "BasicStatistics").creator is second.creator, True)
    check("find null manager %r alone is not found" % null,
          find_factory(registry_with(empty), "BasicStatistics").found, False)
    check("found tests the manager qword %r" % null,
          FoundFactory(manager=null).found, False)
# A wrong type key never matches.
reg3 = Registry()
e3 = RegistryEntry()
e3.map.insert("TableFactory", [basic_factory])
reg3.add_entry(e3)
check("find wrong type", find_factory(reg3, "BasicStatistics").found, False)

# --- create_by_name 0x6076b20: success -------------------------------
slot = SharedPtrSlot()
status = create_by_name(registry_with(basic_factory), "BasicStatistics", slot)
check("create ok", status, Status.ok())
check_true("create obj", slot.obj is not None)
check("create obj vptr", slot.obj.vptr, STATISTICS_IMPL_VPTR)
check("create obj size", slot.obj.size, STATISTICS_IMPL_SIZE)
check("create obj flags", slot.obj.flags_byte, 3)
check("create control vptr", slot.control.vptr, COUNTED_STATS_VPTR)
check("create control use", slot.control.use_count, 1)
check("create control weak", slot.control.weak_count, 1)
check("create control obj", slot.control.obj is slot.obj, True)

# A second create releases the old control (dispose + destroy).
old_obj, old_control = slot.obj, slot.control
status2 = create_by_name(registry_with(basic_factory), "BasicStatistics", slot)
check("create again ok", status2, Status.ok())
check_true("create again new obj", slot.obj is not old_obj)
check("old control released", old_control.use_count, 0)
check("old control disposed", old_control.disposed, True)
check("old control destroyed", old_control.destroyed, True)
check("old obj destroyed", old_obj.destroyed, True)
check("new control fresh", slot.control.use_count, 1)

# --- create_by_name: not found ---------------------------------------
slot2 = SharedPtrSlot()
status3 = create_by_name(registry_with(basic_factory), "NoSuch", slot2)
check("create not found", status3,
      Status(3, 0, "Could not load Statistics: NoSuch", 0))
check("create not found slot empty", slot2.obj, None)
check("create not found control", slot2.control, None)

# --- create_by_name: creator failure variants ------------------------
def failing_creator(err_msg, install=False):
    def creator(functor, name, slot, err):
        obj = None
        if install:
            obj = StatisticsImpl()
            slot.set(obj)
        if err_msg is not None:
            err[0] = err_msg
        return None
    return creator


def registry_with_creator(creator, name="BasicStatistics"):
    factory = FactoryEntry(PatternEntry(name), creator=creator)
    return registry_with(factory)


slot3 = SharedPtrSlot()
st = create_by_name(registry_with_creator(failing_creator(None)),
                    "BasicStatistics", slot3)
check("create fail no err", st,
      Status(4, 0, "Could not load Statistics: BasicStatistics", 0))
check("create fail slot empty", slot3.obj, None)

slot4 = SharedPtrSlot()
st = create_by_name(registry_with_creator(failing_creator("boom")),
                    "BasicStatistics", slot4)
check("create fail with err", st, Status(4, 0, "boom: BasicStatistics", 0))

# Creator installs then fails: the installed object is disposed.
installed = []
def install_then_fail(functor, name, slot, err):
    obj = StatisticsImpl()
    installed.append(obj)
    slot.set(obj)
    return None

slot5 = SharedPtrSlot()
st = create_by_name(registry_with_creator(install_then_fail),
                    "BasicStatistics", slot5)
check("create fail installed status", st,
      Status(4, 0, "Could not load Statistics: BasicStatistics", 0))
check("create fail installed destroyed", installed[0].destroyed, True)
check("create fail installed size", installed[0].deleted_size,
      STATISTICS_IMPL_SIZE)
check("create fail slot empty", slot5.obj, None)

# Creator returns an object without installing it: "unguarded", and
# the returned object is NOT deleted on this path.
leaked = []
def return_without_install(functor, name, slot, err):
    obj = StatisticsImpl()
    leaked.append(obj)
    return obj

slot6 = SharedPtrSlot()
st = create_by_name(registry_with_creator(return_without_install),
                    "BasicStatistics", slot6)
check("create unguarded", st,
      Status(4, 0,
             "Cannot make a shared Statistics from unguarded one : "
             "BasicStatistics", 0))
check("create unguarded not deleted", leaked[0].destroyed, False)
check("create unguarded slot empty", slot6.obj, None)

installed_raise = []
def install_then_raise(functor, name, slot, err):
    obj = StatisticsImpl()
    installed_raise.append(obj)
    slot.set(obj)
    raise RuntimeError("creator raised")

slot7 = SharedPtrSlot()
try:
    create_by_name(registry_with_creator(install_then_raise),
                   "BasicStatistics", slot7)
    check("create raise propagates", False, True)
except RuntimeError:
    check("create raise propagates", True, True)
check("create raise installed destroyed",
      installed_raise[0].destroyed, True)
check("create raise installed size",
      installed_raise[0].deleted_size, STATISTICS_IMPL_SIZE)
check("create raise slot empty", slot7.obj, None)
check("create raise control empty", slot7.control, None)

uninstalled_raise = []
def raise_without_install(functor, name, slot, err):
    uninstalled_raise.append(StatisticsImpl())
    raise RuntimeError("creator raised")

slot8 = SharedPtrSlot()
try:
    create_by_name(registry_with_creator(raise_without_install),
                   "BasicStatistics", slot8)
    check("create raise bare propagates", False, True)
except RuntimeError:
    check("create raise bare propagates", True, True)
check("create raise uninstalled not deleted",
      uninstalled_raise[0].destroyed, False)
check("create raise bare slot empty", slot8.obj, None)

# --- delete_object fast path ------------------------------------------
victim = StatisticsImpl()
delete_object(victim)
check("delete fast destroyed", victim.destroyed, True)
check("delete fast size", victim.deleted_size, STATISTICS_IMPL_SIZE)
check("delete none ok", delete_object(None), None)

# --- hash_bytes strided view ------------------------------------------
def _spaced(raw):
    out = bytearray()
    for byte in raw:
        out += bytes([byte, 0xEE])
    return memoryview(bytes(out))[::2]


for _raw in (b"hello", b"hello world hello!"):
    for _view in (_spaced(_raw), memoryview(_raw)[::-1],
                  memoryview(bytearray(_raw * 2)).cast(
                      "B", (2, len(_raw)))):
        try:
            hash_bytes(_view)
            check("strided view refused", False, True)
        except ValueError:
            check("strided view refused", True, True)
check("contiguous view hash", hash_bytes(memoryview(b"hello")),
      hash_bytes(b"hello"))


class _Blob(bytes):
    pass


for _bad in ([104, 101, 108, 108, 111], _Blob(b"hello")):
    try:
        hash_bytes(_bad)
        check("non-exact data refused", False, True)
    except ValueError:
        check("non-exact data refused", True, True)
try:
    hash_bytes(b"hello", True)
    check("bool seed refused", False, True)
except ValueError:
    check("bool seed refused", True, True)



# --- respelled modelled fields ----------------------------------------
# A str-subclass key hash-equal to a modelled field name is not
# the stored field: respelled fields refuse with the
# missing-field ValueError instead of driving find/create.
class _Resp(str):
    pass


def _respell(obj, name):
    obj.__dict__[_Resp(name)] = obj.__dict__.pop(name)
    return obj


def _registry():
    reg = Registry()
    entry = RegistryEntry()
    entry.map.insert(TYPE_KEY,
                     [FactoryEntry(PatternEntry("BasicStatistics"))])
    reg.add_entry(entry)
    return reg


try:
    find_factory(_respell(_registry(), "entries"),
                 "BasicStatistics")
    check("respelled registry entries refused", False, True)
except ValueError:
    check("respelled registry entries refused", True, True)
# parent is read only on the no-match arm.
check("respelled registry parent unread on match",
      find_factory(_respell(_registry(), "parent"),
                   "BasicStatistics").found, True)
try:
    find_factory(_respell(_registry(), "parent"), "Nope")
    check("respelled registry parent refused", False, True)
except ValueError:
    check("respelled registry parent refused", True, True)
_reg = _registry()
_respell(_reg.entries[0], "map")
try:
    find_factory(_reg, "BasicStatistics")
    check("respelled entry map refused", False, True)
except ValueError:
    check("respelled entry map refused", True, True)
for _name in ("pattern", "manager", "creator", "functor"):
    _reg = _registry()
    _respell(_reg.entries[0].map.find(TYPE_KEY)[0], _name)
    try:
        find_factory(_reg, "BasicStatistics")
        check("respelled factory %s refused" % _name, False, True)
    except ValueError:
        check("respelled factory %s refused" % _name, True, True)
for _name in ("name", "name_length", "sub_patterns"):
    try:
        _respell(PatternEntry("BasicStatistics"), _name).matches(
            "BasicStatistics")
        check("respelled pattern %s refused" % _name, False, True)
    except ValueError:
        check("respelled pattern %s refused" % _name, True, True)
# extra_patterns is read only after the own name misses.
check("respelled pattern extra_patterns unread on match",
      _respell(PatternEntry("BasicStatistics"),
               "extra_patterns").matches("BasicStatistics"), True)
try:
    _respell(PatternEntry("BasicStatistics"),
             "extra_patterns").matches("Nope")
    check("respelled pattern extra_patterns refused", False, True)
except ValueError:
    check("respelled pattern extra_patterns refused", True, True)
# flag/offset are read only on the sub-pattern arm: respelled
# there they refuse, respelled on the empty-sub-pattern arm
# they stay unread.
for _name in ("flag", "offset"):
    check("respelled pattern %s unread" % _name,
          _respell(PatternEntry("BasicStatistics"), _name).matches(
              "BasicStatistics"), True)
    try:
        # flag gates the whole-query arm; offset gates the
        # longer-query arm.
        _respell(PatternEntry("Foo", sub_patterns=[(2, "Bar")]),
                 _name).matches("Foo" if _name == "flag"
                                else "FooBar")
        check("respelled pattern %s refused" % _name, False, True)
    except ValueError:
        check("respelled pattern %s refused" % _name, True, True)
_slot = _respell(SharedPtrSlot(), "control")
try:
    create_by_name(_registry(), "BasicStatistics", _slot)
    check("respelled shared slot control refused", False, True)
except ValueError:
    check("respelled shared slot control refused", True, True)
check("exact registry still creates",
      create_by_name(_registry(), "BasicStatistics",
                     SharedPtrSlot()).is_ok(), True)


# --- TDD checks: Status.is_ok byte width (0x60779b4/0x6076c2e) and CountedPtr.release 0x100000001/u32/weak reload ---
from registry_create_115 import CountedPtr as _Ctrl9, StatisticsImpl as _Stats9
check("Status.is_ok masks code at byte width (0x60779b4)",
      Status(code=0x100).is_ok(), True)
check("Status.is_ok nonzero low byte is False (0x60779b4)",
      Status(code=0x104).is_ok(), False)
_seen9 = []
_cb9 = _Ctrl9(_Stats9(4), 0x64D0000)
_cb9.on_dispose = lambda c: _seen9.append((c.use_count, c.weak_count))
_cb9.release()
check("CountedPtr.release (1,1) fast path zeroes before dispose (0x6077bbb)",
      _seen9 == [(0, 0)] and _cb9.disposed and _cb9.destroyed, True)
_cb9_wrap = _Ctrl9(_Stats9(4), 0x64D0000)
_cb9_wrap.use_count = (1 << 32) + 2
_cb9_wrap.release()
check("CountedPtr.release wraps use_count at 32-bit dword (0x6071ca5)",
      _cb9_wrap.use_count == 1 and not _cb9_wrap.disposed, True)
_cb9_rel = _Ctrl9(_Stats9(4), 0x64D0000)
_cb9_rel.use_count = 1
_cb9_rel.weak_count = 2
_cb9_rel.on_dispose = lambda c: setattr(c, "weak_count", c.weak_count - 1)
_cb9_rel.release()
check("CountedPtr.release reloads weak_count post-dispose (0x6071ca5)",
      (_cb9_rel.use_count, _cb9_rel.weak_count) == (0, 0) and _cb9_rel.destroyed, True)

# The "Could not load " prefix is built inline as two overlapping qword
# stores (0x607702a at +0, 0x6077041 at +7; again at 0x60771ee and
# 0x6077200) with length 0xf, then the 10-byte "Statistics" literal at
# 0x4465db is appended: no "to " between them.
_prefix = bytearray(15)
_prefix[0:8] = (0x6F6E20646C756F43).to_bytes(8, "little")
_prefix[7:15] = (0x2064616F6C20746F).to_bytes(8, "little")
check("could-not-load message matches the stored immediates",
      MSG_COULD_NOT_LOAD.encode(), bytes(_prefix) + b"Statistics")

# 0x6071a85 -> 0x60716d0 (0x60716fc..0x6071713): signed int32 shard_bits loop
for _hw, _want_bits in ((0, 3), (1, 3), (8, 3), (9, 4), (16, 4),
                        (17, 5), (32, 5), (33, 6), (64, 6),
                        (0x40000000, 30), (0x80000000, 3), (0xFFFFFFFF, 3)):
    _st = StatisticsImpl(hardware_concurrency=_hw)
    check("shard_bits(%#x)" % _hw, (_st.shard_bits, _st.shard_count),
          (_want_bits, 1 << _want_bits))
try:
    StatisticsImpl(hardware_concurrency=0x40000001)
    check("shard_bits(0x40000001) non-terminating raises ValueError", False, True)
except ValueError:
    check("shard_bits(0x40000001) non-terminating raises ValueError", True, True)


# Creator installs then raises a BaseException: the installed
# object is still disposed and the exception propagates.
for _failure in (KeyboardInterrupt(), SystemExit(3)):
    _installed = []

    def _install_then_base_raise(functor, name, slot, err,
                                 failure=_failure,
                                 installed=_installed):
        obj = StatisticsImpl()
        installed.append(obj)
        slot.set(obj)
        raise failure

    _slot = SharedPtrSlot()
    try:
        create_by_name(registry_with_creator(_install_then_base_raise),
                       "BasicStatistics", _slot)
        check("create base raise propagates", False, True)
    except BaseException as _caught:
        check("create base raise propagates", _caught is _failure, True)
    check("create base raise installed destroyed",
          _installed[0].destroyed, True)
    check("create base raise installed size",
          _installed[0].deleted_size, STATISTICS_IMPL_SIZE)
    check("create base raise slot empty", _slot.obj, None)

# 0x60778f4 / 0x60779e0 / 0x6077a38 / 0x6077adb test 64-bit pointers against 0.
for _z in (0, 1 << 64):
    delete_object(_z)
    _cp_z = CountedPtr(_z, 0x64D2F00)
    _cp_z.dispose()
    check(f"CountedPtr.dispose treats {_z:#x} obj as null", _cp_z.disposed, False)

print("%d checks, %d failed" % (CHECKS, len(FAILED)))
for line in FAILED:
    print("FAIL: " + line)
sys.exit(1 if FAILED else 0)
