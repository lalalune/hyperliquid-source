"""Standalone checks: exact-int width guards in async_duration_step_2f760_115."""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import async_duration_step_2f760_115 as m

checks = 0

def ok(cond, label):
    global checks
    checks += 1
    assert cond, label

def raises(fn, exc, label):
    global checks
    checks += 1
    try:
        fn()
    except exc:
        return
    raise AssertionError(label)

class Evil(int):
    def __and__(self, other):
        return 0

bits_1_5 = struct.unpack("<Q", struct.pack("<d", 1.5))[0]
ok(m.convert_f64_seconds(bits_1_5) == (1, 500_000_000), "plain 1.5s")
ok(m.convert_f64_seconds(0) == (0, 0), "zero")
ok(m._check_bits((1 << 64) + 5) == 5, "mask64 kept")
ok(m._byte(0x1FF, "x") == 0xFF, "mask8 kept")
ok(m.StepObject(3).tag == 3, "plain tag")
raises(lambda: m.convert_f64_seconds(Evil(bits_1_5)), TypeError, "subclass bits rejected")
raises(lambda: m._check_bits(Evil(1)), TypeError, "subclass _check_bits rejected")
raises(lambda: m._byte(Evil(1), "x"), ValueError, "subclass _byte rejected")
raises(lambda: m.StepObject(Evil(3)), ValueError, "subclass tag rejected")
raises(lambda: m.StepObject(0, Evil(0)), TypeError, "subclass f64_bits rejected")
raises(lambda: m.StepObject(3, 0, Evil(1)), ValueError, "subclass value_flag rejected")
raises(lambda: m.convert_f64_seconds(True), TypeError, "bool bits rejected")
raises(lambda: m._byte(True, "x"), ValueError, "bool byte rejected")
raises(lambda: m.convert_f64_seconds(1.5), TypeError, "float bits rejected")
raises(lambda: m._byte(1.5, "x"), ValueError, "float byte rejected")
# step()/unwind shapes: exact StepObject and exact bool outcomes.
class LyingStep(m.StepObject):
    pass

raises(lambda: m.step(LyingStep(3), True), ValueError, "subclass obj rejected")
raises(lambda: m.step({"tag": 3}, True), ValueError, "dict obj rejected")
raises(lambda: m.unwind_poisons_tag(LyingStep(3)), ValueError,
       "subclass unwind obj rejected")
for bad in ("false", [0], 2, None):
    raises(lambda bad=bad: m.step(m.StepObject(3), bad), ValueError,
           "truthy predicate_result rejected")
    raises(lambda bad=bad: m.step(m.StepObject(3), False, bad), ValueError,
           "truthy counter_reaches_zero rejected")
ok(m.step(m.StepObject(3), True) == (True, [("predicate", m.PREDICATE)]),
   "plain predicate-true step")
ok(m.step(m.StepObject(3), False, False)[0] is False,
   "plain predicate-false step")
# Panic kind/tag are exact modelled bytes; deleted fields refuse.
raises(lambda: m.ConversionPanic(True), ValueError, "bool conversion kind rejected")
raises(lambda: m.ConversionPanic(2), ValueError, "unmodelled conversion kind rejected")
raises(lambda: m.GuardPanic(True), ValueError, "bool guard tag rejected")
raises(lambda: m.GuardPanic(3), ValueError, "unmodelled guard tag rejected")
ok(m.ConversionPanic(1).kind == 1, "plain conversion kind")
ok(m.GuardPanic(2).tag == 2, "plain guard tag")
for field in ("tag", "f64_bits", "value_flag"):
    _obj = m.StepObject(0 if field == "f64_bits" else 3)
    delattr(_obj, field)
    if field == "value_flag":
        _obj = m.StepObject(3)
        delattr(_obj, field)
        raises(lambda _obj=_obj: m.step(_obj, False), ValueError,
               "deleted value_flag rejected")
    else:
        raises(lambda _obj=_obj: m.step(_obj, True), ValueError,
               "deleted %s rejected" % field)
# A str-subclass key hash-equal to a field name is not the stored
# field: respelled tag/f64_bits/value_flag refuse on the arm that
# reads them (value_flag selects the destructor callee), and stay
# unread on the tag-3 predicate-true arm.
class Resp(str):
    pass

def _respell(obj, name):
    obj.__dict__[Resp(name)] = obj.__dict__.pop(name)
    return obj

_obj = _respell(m.StepObject(3), "tag")
raises(lambda: m.step(_obj, True), ValueError, "respelled tag rejected")
_obj = _respell(m.StepObject(0), "f64_bits")
raises(lambda: m.step(_obj, True), ValueError,
       "respelled f64_bits rejected")
_obj = _respell(m.StepObject(3, 0, 1), "value_flag")
raises(lambda: m.step(_obj, False), ValueError,
       "respelled value_flag rejected")
_obj = _respell(m.StepObject(3), "f64_bits")
ok(m.step(_obj, True) == (True, [("predicate", m.PREDICATE)]),
   "respelled unread f64_bits still steps")
_obj = _respell(m.StepObject(3), "value_flag")
ok(m.step(_obj, True)[0] is True,
   "respelled unread value_flag still steps")
ok(m.step(m.StepObject(3), True)[0] is True, "exact fields still step")
# A malformed counter outcome is refused before any effect: the
# construct/predicate calls must not run (and the constructed flag
# must not be stored) for a step that then refuses. On the
# predicate-true arm the counter stays unread.
_calls = []
_obj = m.StepObject(0)
raises(lambda: m.step(_obj, False, "false", 7, on_call=_calls.append),
       ValueError, "malformed counter refused")
ok(_calls == [], "no effect before counter refusal")
ok(_obj.tag == 0 and _obj.value_flag == 0,
   "no store before counter refusal")
ok(m.step(m.StepObject(3), True, "false")[0] is True,
   "counter unread on predicate-true arm")
# Same for a malformed value_flag selector on the tag-3 arm.
_calls = []
_obj = _respell(m.StepObject(3, 0, 1), "value_flag")
raises(lambda: m.step(_obj, False, True, on_call=_calls.append),
       ValueError, "respelled value_flag refused")
ok(_calls == [], "no effect before value_flag refusal")
# Pinned constants 0015: _MASK64=255 truncated the f64
# bits to a byte; _NANOS_PER_SEC=0 zeroed the nanos of a
# 1.5s conversion; a rebound callee spelled that effect
# address 0; empty message tables refused modelled panic
# kinds/tags as unmodelled instead of carrying their text.
_saved_0015 = {name: getattr(m, name) for name in (
    '_MASK64', '_NANOS_PER_SEC', 'CONSTRUCTOR', 'PREDICATE',
    'DESTRUCTOR_FOR_FLAG_ZERO', 'DESTRUCTOR_FOR_FLAG_NONZERO',
    'RELEASE', 'CONVERSION_MESSAGES', 'GUARD_MESSAGES')}
try:
    for _field, _bad, _call in (
            ('_MASK64', 255,
             lambda: m.convert_f64_seconds(bits_1_5)),
            ('_NANOS_PER_SEC', 0,
             lambda: m.convert_f64_seconds(bits_1_5)),
            ('CONSTRUCTOR', 0,
             lambda: m.step(m.StepObject(0), True)),
            ('PREDICATE', 0,
             lambda: m.step(m.StepObject(3), True)),
            ('DESTRUCTOR_FOR_FLAG_ZERO', 0,
             lambda: m.step(m.StepObject(3, 0, 0), False)),
            ('DESTRUCTOR_FOR_FLAG_NONZERO', 0,
             lambda: m.step(m.StepObject(3, 0, 1), False)),
            ('RELEASE', 0,
             lambda: m.step(m.StepObject(3), False, False)),
            ('CONVERSION_MESSAGES', {},
             lambda: m.ConversionPanic(0)),
            ('GUARD_MESSAGES', {}, lambda: m.GuardPanic(1))):
        setattr(m, _field, _bad)
        try:
            raises(_call, ValueError,
                   "tampered %s refused 0015" % _field)
        finally:
            setattr(m, _field, _saved_0015[_field])
finally:
    for _name, _value in _saved_0015.items():
        setattr(m, _name, _value)
ok(m.convert_f64_seconds(bits_1_5) == (1, 500_000_000),
   "intact conversion still 1.5s 0015")
ok(m.step(m.StepObject(3), True)
   == (True, [("predicate", m.PREDICATE)]),
   "intact predicate step 0015")
ok(m.step(m.StepObject(3, 0, 1), False)[1][-2]
   == ("destroy", m.DESTRUCTOR_FOR_FLAG_NONZERO),
   "intact destructor step 0015")
print(f"PASS {checks} checks")
