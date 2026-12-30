"""A deleted Obj slot is a malformed record, not a raw crash.

Obj construction sets every modelled slot, but deleting one after
construction used to crash the tag-3/tag-4 queries with a raw
AttributeError, while every other malformed shape in the module
refuses with ValueError. Slots on an arm that is never read (the
handler/deliver callees on the zero-out arm) stay unread.
"""

import importlib
import importlib.util
import os
import sys
from pathlib import Path


def _load():
    override = os.environ.get("MODULE_PATH")
    if override:
        spec = importlib.util.spec_from_file_location(
            "tag3_tag4_queries_1af0_1e40_115", override)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
        return mod
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root))
    return importlib.import_module(
        "tools.tag3_tag4_queries_1af0_1e40_115")


m = _load()


def _obj(**over):
    kw = dict(chain_head=[m.WALKER] * 13, limit8=10, limit10=1,
              flags18=0, target="target", slot20=lambda: 5)
    kw.update(over)
    return m.Obj(**kw)


def _refuses(fn, label):
    try:
        fn()
    except ValueError:
        return
    except Exception as exc:  # raw crash, not the module refusal
        raise AssertionError(
            "%s crashed raw with %s: %s"
            % (label, type(exc).__name__, exc))
    raise AssertionError("%s accepted a deleted Obj slot" % label)


def test_deleted_obj_slots_refuse_with_value_error():
    for slot in ("slot20", "limit8"):
        obj = _obj()
        delattr(obj, slot)
        _refuses(lambda: m.limit_check(obj),
                 "limit_check without %s" % slot)
    for slot in ("flags18", "counter30", "limit10"):
        obj = _obj()
        delattr(obj, slot)
        _refuses(lambda: m.gate(obj, 3), "gate without %s" % slot)
    for slot in ("chain_head", "target"):
        obj = _obj()
        delattr(obj, slot)
        calls = []
        _refuses(
            lambda: m.tag3_query(
                obj, (b"A", 1),
                handler=lambda i: calls.append(i) or 0,
                deliver=lambda *a: calls.append("deliver")),
            "tag3_query without %s" % slot)
        # The refusal lands before the handler/deliver side effects.
        assert calls == [], (slot, calls)


def test_zero_out_arm_still_skips_callees_and_pair():
    out, framed = m.tag3_query(_obj(flags18=0x02), ("AB", 2))
    assert framed is None
    assert out == {"u32": 0, "u16": 0, "qword": 0}


def test_intact_obj_still_queries():
    delivered = []
    out, framed = m.tag3_query(
        _obj(), (b"AB", 2), handler=lambda i: 0x99,
        deliver=lambda o, t, f: delivered.append((t, f)))
    assert framed is not None and delivered == [("target", framed)]


if __name__ == "__main__":
    test_deleted_obj_slots_refuse_with_value_error()
    test_zero_out_arm_still_skips_callees_and_pair()
    test_intact_obj_still_queries()
    print("deleted Obj slot tests passed: 3")
