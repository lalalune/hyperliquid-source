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
    # A node missing id/callee_arg/next refuses before any
    # store or callback, not after a half-reset + KeyError.
    for node in ({"next": None, "callee_arg": 7},
                 {"id": 1, "next": None},
                 {"id": 1, "callee_arg": 7}):
        obj = fresh(); obj["block_0x48"] = bytearray(b"\xaa" * 0x38)
        obj["list_0xa8"]["head"] = node
        calls = []
        raises(lambda: element_reset(obj, calls.append),
               "malformed node refused")
        check(calls == [] and obj["dword_0x00"] == 1
              and obj["buf_0x08"] == bytearray(b"x")
              and obj["block_0x48"][0] == 0xAA,
              "malformed node leaves object untouched")
    obj = fresh()
    obj["list_0xa8"]["head"] = {"id": 42, "next": None, "callee_arg": 7}
    calls = []
    check(element_reset(obj, calls.append)
          == {"deletes": [(42, 0x30)], "node_calls": [7]}
          and calls == [7], "valid node still resets")
    class EvilKey(str): pass
    obj = fresh()
    obj["list_0xa8"]["head"] = {EvilKey("id"): 42, EvilKey("next"): None, EvilKey("callee_arg"): 7}
    raises(lambda: element_reset(obj, lambda v: None), "str-subclass node keys refused")
    print(f"{CHECKS[0]} checks pass")
if __name__=="__main__": main()
