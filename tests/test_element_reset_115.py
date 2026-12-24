"""Native qword checks for element_reset_115 _qword."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from element_reset_115 import EMBEDDED, _qword, element_reset, string_field
CHECKS=[0]
def check(c,l):
    assert c,l; CHECKS[0]+=1
def raises(fn,l):
    try: fn()
    except ValueError: CHECKS[0]+=1
    else: raise AssertionError(l)
class EvilInt(int):
    def __and__(self, other): return 999
def main():
    check(_qword("x",5)==5,"in-width")
    check(_qword("x",(1<<64)+5)==5,"wide wraps")
    check(_qword("x",-1)==(1<<64)-1,"negative wraps")
    check(_qword("x",0)==0,"zero")
    raises(lambda:_qword("x",EvilInt(5)),"int subclass refused")
    raises(lambda:_qword("x",True),"bool refused")
    raises(lambda:_qword("x",1.0),"float refused")
    raises(lambda:_qword("x","5"),"str refused")
    raises(lambda:_qword("x",None),"None refused")
    # Exact documented shapes: obj/arrays/elements/fields/nodes
    # are plain dicts, elements a plain list, buffers/block plain
    # bytearrays; past-live entries and an embedded capacity
    # stay unread, and a non-callable callback refuses before
    # any store when a node exists.
    def fresh():
        return {
            "dword_0x00": 1, "buf_0x08": bytearray(b"x"),
            "qword_0x10": 2, "field_0x20": 3,
            "buf_0x28": bytearray(b"y"), "qword_0x30": 4,
            "block_0x48": bytearray(0x38),
            "array_0x80": {"elements": [
                {"field": string_field(EMBEDDED, "unread")}, "junk"],
                "live": 1},
            "list_0xa8": {"head": None, "field_0xb0": 0,
                          "field_0xb8": 0, "field_0xc0": 9},
            "array_0xc8": {"elements": [], "live": 0},
            "array_0xe0": {"elements": [], "live": 0},
            "field_0xf8": 5, "field_0x100": 0, "field_0x110": 6,
            "field_0x118": 0, "field_0x128": 7, "field_0x130": 8,
            "field_0x134": 9, "field_0x140": 10,
            "buf_0x138": bytearray(b"z"), "field_0x158": 11,
            "field_0x15c": 12, "field_0x168": 13,
            "buf_0x160": bytearray(b"w"),
        }
    out = element_reset(fresh(), None)
    check(out == {"deletes": [], "node_calls": []}, "valid reset, no nodes")
    class LyingDict(dict):
        pass
    class LyingList(list):
        pass
    def bad(mutate, label):
        obj = fresh(); mutate(obj)
        raises(lambda: element_reset(obj, None), label)
    bad(lambda o: o.update(array_0x80=LyingDict(o["array_0x80"])),
        "array dict subclass refused")
    bad(lambda o: o["array_0x80"].update(elements=LyingList()),
        "elements list subclass refused")
    bad(lambda o: o["array_0x80"].update(elements=[LyingDict(
        field=string_field(None, 1))]), "element subclass refused")
    bad(lambda o: o["array_0x80"].update(elements=[
        {"field": LyingDict(ptr=None, other=1)}]),
        "field subclass refused")
    bad(lambda o: o.update(buf_0x08="x"), "string buffer refused")
    bad(lambda o: o.update(block_0x48=bytes(0x38)),
        "bytes block refused")
    bad(lambda o: o.update(list_0xa8=LyingDict(o["list_0xa8"])),
        "list subclass refused")
    raises(lambda: element_reset(LyingDict(fresh()), None),
           "obj subclass refused")
    obj = fresh()
    obj["list_0xa8"]["head"] = {"id": 1, "next": None, "callee_arg": 7}
    raises(lambda: element_reset(obj, None),
           "non-callable callback refused")
    check(obj["dword_0x00"] == 1 and obj["buf_0x08"] == bytearray(b"x"),
          "refused callback leaves object untouched")
    print(f"{CHECKS[0]} checks pass")

def test_pinned_constants_refused_0915():
    # MASK64 rebound to a 32-bit mask truncated live counts and tail
    # qwords, read a heap pointer above 32 bits as null so its buffer
    # was never deleted, and wrapped delete sizes early; deleted, the
    # reset crashed raw. The name could be rebound or deleted unchecked.
    import element_reset_115 as mod
    names = ('MASK64')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.element_reset({}, None)
        except ValueError as exc:
            assert 'not the pinned value' in str(exc), exc
        else:
            raise AssertionError('tampered constant accepted')
    try:
        for field in names:
            setattr(mod, field, object())
            try:
                refused()
            finally:
                setattr(mod, field, saved[field])
        mod.MASK64 = 0xffffffff
        try:
            refused()
        finally:
            mod.MASK64 = saved['MASK64']
        del mod.MASK64
        try:
            refused()
        finally:
            mod.MASK64 = saved['MASK64']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.MASK64 == 0xffffffffffffffff
    _obj = {
        'dword_0x00': 1, 'buf_0x08': bytearray(b'x'),
        'qword_0x10': 2, 'field_0x20': 3,
        'buf_0x28': bytearray(b'y'), 'qword_0x30': 4,
        'block_0x48': bytearray(0x38),
        'array_0x80': {'elements': [
            {'field': mod.string_field(mod.EMBEDDED, 'unread')}],
            'live': 1},
        'list_0xa8': {'head': None, 'field_0xb0': 0,
                      'field_0xb8': 0, 'field_0xc0': 9},
        'array_0xc8': {'elements': [], 'live': 0},
        'array_0xe0': {'elements': [], 'live': 0},
        'field_0xf8': 5, 'field_0x100': 0, 'field_0x110': 6,
        'field_0x118': 0, 'field_0x128': 7, 'field_0x130': 8,
        'field_0x134': 9, 'field_0x140': 10,
        'buf_0x138': bytearray(b'z'), 'field_0x158': 11,
        'field_0x15c': 12, 'field_0x168': 13,
        'buf_0x160': bytearray(b'w'),
    }
    assert mod.element_reset(_obj, None) == {'deletes': [], 'node_calls': []}

if __name__=="__main__":
    test_pinned_constants_refused_0915()
    main()
